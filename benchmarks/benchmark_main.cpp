//==============================================================================
// VeilHook benchmarks (PRD §13.1, §13.4; ADR-0017).
//
// Report-only benchmark comparing a direct baseline call against each
// implemented Safe hook mode on a controlled executable target page:
//
//   baseline                  direct call to the target function
//   function_hook_direct      non-capturing function-pointer detour
//   function_hook_capturing   capturing lambda detour
//   function_hook_context     HookContext callback with call_original()
//   generated_code            AsmJit CodeBuilder-generated detour body
//   register_hook             CreateRegisterHook saved-context callback
//   trampoline_original       GetOriginal<Fn> call through the trampoline
//
// Every report records CPU/OS/compiler/build metadata, hook configuration,
// measurement method, iteration counts, baseline and variance/summary
// statistics. CI runs a bounded smoke profile; no performance threshold is
// enforced.
//
// Usage:
//   veilhook_benchmarks [--iterations N] [--warmup N] [--samples N]
//                       [--json PATH] [--text PATH]
//==============================================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <asmjit/x86.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <expected>
#include <fstream>
#include <memory>
#include <optional>
#include <print>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "VeilHook/RegisterContext.hpp"
#include "VeilHook/VeilHook.hpp"
#include "VeilHook/Version.hpp"
#include "memory/MemoryOperations.hpp"
#include "veilhook_benchmarks/BenchmarkBuildConfig.hpp"

namespace
{

using namespace VeilHook;

constexpr auto kPage = std::size_t{0x1000};
constexpr auto kDefaultIterations = std::uint64_t{200000};
constexpr auto kDefaultWarmup = std::uint64_t{20000};
constexpr auto kDefaultSamples = std::uint64_t{7};
constexpr auto kMaxIterations = std::uint64_t{1000000000};

using AddFn = int (*)(int, int);
using AddSig = int(int, int);

// int __fastcall add(int, int): mov eax, ecx ; add eax, edx ; ret.
constexpr std::array<std::byte, 5> kAddCode = {std::byte{0x89}, std::byte{0xC8},
                                               std::byte{0x01}, std::byte{0xD0},
                                               std::byte{0xC3}};

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  auto* fn = reinterpret_cast<AddFn>(address);  // NOLINT
  return fn(a, b);
}

auto DetourAdd(int a, int b) -> int { return a + b + 1; }

volatile std::uint64_t g_sink = 0;

//------------------------------------------------------------------------------
// Environment metadata
//------------------------------------------------------------------------------

auto CpuBrand() -> std::string
{
  std::array<int, 4> regs{};
  __cpuid(regs.data(), static_cast<int>(0x80000000U));
  const auto max_leaf = static_cast<std::uint32_t>(regs[0]);
  if (max_leaf < 0x80000004U) { return "unknown x86-64 CPU"; }

  std::array<char, 49> brand{};
  for (std::uint32_t leaf = 0; leaf < 3; ++leaf)
  {
    __cpuid(regs.data(), static_cast<int>(0x80000002U + leaf));
    const auto offset = static_cast<std::size_t>(leaf) * 16;
    std::memcpy(brand.data() + offset, regs.data(), 16);
  }
  brand[48] = '\0';

  std::string result(brand.data());
  const auto first = result.find_first_not_of(' ');
  if (first == std::string::npos) { return "unknown x86-64 CPU"; }
  const auto last = result.find_last_not_of(' ');
  result = result.substr(first, last - first + 1);
  const auto nul = result.find('\0');
  if (nul != std::string::npos) { result.resize(nul); }
  return result.empty() ? "unknown x86-64 CPU" : result;
}

constexpr auto kWindowsVersionKey =
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

auto ReadRegistryString(const char* value_name) -> std::string
{
  std::array<char, 256> buffer{};
  auto size = static_cast<DWORD>(buffer.size());
  if (::RegGetValueA(HKEY_LOCAL_MACHINE, kWindowsVersionKey, value_name,
                     RRF_RT_REG_SZ, nullptr, buffer.data(),
                     &size) != ERROR_SUCCESS)
  {
    return {};
  }
  return buffer.data();
}

auto WindowsProductName() -> std::string
{
  const auto product = ReadRegistryString("ProductName");
  const auto display = ReadRegistryString("DisplayVersion");
  const auto build = ReadRegistryString("CurrentBuildNumber");
  std::string result = product.empty() ? "Windows" : product;
  if (!display.empty()) { result += " " + display; }
  if (!build.empty()) { result += " (build " + build + ")"; }
  return result;
}

struct OsInfo
{
  std::string name;
  std::string version;
  std::string build;
};

auto QueryOsInfo() -> OsInfo
{
  OsInfo info;
  info.name = WindowsProductName();

  using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
  OSVERSIONINFOW os{};
  os.dwOSVersionInfoSize = sizeof(os);
  HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  if (ntdll != nullptr)
  {
    // Go through void* so clang-cl's -Wcast-function-type-mismatch does not
    // reject the FARPROC signature mismatch (the resolved symbol has the
    // documented RtlGetVersion signature).
    auto* get_version = reinterpret_cast<RtlGetVersionFn>(
        reinterpret_cast<void*>(::GetProcAddress(ntdll, "RtlGetVersion")));
    if (get_version != nullptr && get_version(&os) == 0)
    {
      info.version = std::to_string(os.dwMajorVersion) + "." +
                     std::to_string(os.dwMinorVersion) + "." +
                     std::to_string(os.dwBuildNumber);
      info.build = std::to_string(os.dwBuildNumber);
      if (info.name.empty()) { info.name = "Windows " + info.version; }
      return info;
    }
  }
  if (info.name.empty()) { info.name = "Windows (unknown version)"; }
  info.version = "unknown";
  info.build = "unknown";
  return info;
}

auto RuntimeCompilerString() -> std::string
{
#ifdef __clang__
  return std::string("clang-cl ") + __clang_version__;
#elifdef _MSC_VER
  return "MSVC _MSC_FULL_VER=" + std::to_string(_MSC_FULL_VER);
#else
  return "unknown compiler";
#endif
}

auto CompilerString() -> std::string
{
  return std::string(kCompilerName) + " " + std::string(kCompilerVersion) +
         " (" + RuntimeCompilerString() + ")";
}

//------------------------------------------------------------------------------
// Target page and hook RAII
//------------------------------------------------------------------------------

struct TargetPage
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeTargetPage(MemoryOperations& memory) -> Result<TargetPage>
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  if (!allocated) { return std::unexpected(allocated.error()); }
  TargetPage page{.allocation = std::move(*allocated)};
  page.address = page.allocation.address();
  if (page.address == 0)
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "target allocation is null");
  }
  auto changed = memory.ChangeProtection(
      page.address, kPage, PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  if (auto written = memory.Write(page.address, kAddCode); !written)
  {
    return std::unexpected(written.error());
  }
  if (auto restored = changed->restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed =
          memory.FlushInstructionCache(page.address, kAddCode.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  return page;
}

class HookGuard
{
 public:
  HookGuard() = default;
  explicit HookGuard(HookId id) noexcept : id_(id) {}
  HookGuard(const HookGuard&) = delete;
  auto operator=(const HookGuard&) -> HookGuard& = delete;
  HookGuard(HookGuard&&) = delete;
  auto operator=(HookGuard&&) -> HookGuard& = delete;

  ~HookGuard() { Reset(); }

  [[nodiscard]] auto Get() const noexcept -> HookId { return id_; }

  auto Release() noexcept -> void { id_ = kInvalidHookId; }

  auto Reset() noexcept -> void
  {
    if (id_ != kInvalidHookId)
    {
      [[maybe_unused]] const auto disabled = DisableHook(id_);
      [[maybe_unused]] const auto removed = RemoveHook(id_);
      id_ = kInvalidHookId;
    }
  }

 private:
  HookId id_ = kInvalidHookId;
};

//------------------------------------------------------------------------------
// Statistics and report model
//------------------------------------------------------------------------------

struct SampleStats
{
  std::vector<double> samples_ns;
  double mean_ns = 0.0;
  double median_ns = 0.0;
  double min_ns = 0.0;
  double max_ns = 0.0;
  double variance_ns2 = 0.0;
  double stddev_ns = 0.0;
  double calls_per_second = 0.0;
};

auto Summarize(const std::vector<double>& samples) -> SampleStats
{
  SampleStats stats;
  stats.samples_ns = samples;
  if (samples.empty()) { return stats; }

  stats.min_ns = *std::ranges::min_element(samples);
  stats.max_ns = *std::ranges::max_element(samples);
  double sum = 0.0;
  for (const double value : samples) { sum += value; }
  stats.mean_ns = sum / static_cast<double>(samples.size());

  double variance_sum = 0.0;
  for (const double value : samples)
  {
    const double diff = value - stats.mean_ns;
    variance_sum += diff * diff;
  }
  stats.variance_ns2 =
      samples.size() > 1
          ? variance_sum / static_cast<double>(samples.size() - 1)
          : 0.0;
  stats.stddev_ns = std::sqrt(stats.variance_ns2);

  auto sorted = samples;
  std::ranges::sort(sorted);
  const auto count = sorted.size();
  if ((count % 2U) == 0U)
  {
    stats.median_ns = (sorted[(count / 2U) - 1U] + sorted[count / 2U]) / 2.0;
  }
  else
  {
    stats.median_ns = sorted[count / 2U];
  }
  stats.calls_per_second = stats.mean_ns > 0.0 ? 1.0e9 / stats.mean_ns : 0.0;
  return stats;
}

struct BenchmarkResult
{
  std::string name;
  std::string description;
  std::string hook_configuration;
  std::uint64_t warmup_iterations = 0;
  std::uint64_t iterations = 0;
  std::uint64_t samples = 0;
  std::uint64_t checksum = 0;
  SampleStats stats;
  double overhead_ns = 0.0;
  double ratio = 0.0;
};

struct MeasurementConfig
{
  std::uint64_t warmup = kDefaultWarmup;
  std::uint64_t iterations = kDefaultIterations;
  std::uint64_t samples = kDefaultSamples;
};

template <typename Callable>
auto RunCase(const std::string& name, const std::string& description,
             const std::string& hook_configuration,
             const MeasurementConfig& config, Callable&& call)
    -> BenchmarkResult
{
  std::uint64_t checksum = 0;
  auto invoke = [&](std::uint64_t count) -> void
  {
    std::uint64_t acc = 0;
    for (std::uint64_t i = 0; i < count; ++i)
    {
      const auto value = static_cast<int>(i & 0x3FFU);
      acc += static_cast<std::uint64_t>(call(value, 22));
    }
    checksum ^= acc;
  };

  invoke(config.warmup);

  std::vector<double> samples;
  samples.reserve(static_cast<std::size_t>(config.samples));
  for (std::uint64_t sample = 0; sample < config.samples; ++sample)
  {
    const auto start = std::chrono::steady_clock::now();
    invoke(config.iterations);
    const auto end = std::chrono::steady_clock::now();
    const auto elapsed_ns =
        std::chrono::duration<double, std::nano>(end - start).count();
    samples.push_back(elapsed_ns / static_cast<double>(config.iterations));
  }
  g_sink = checksum;

  BenchmarkResult result;
  result.name = name;
  result.description = description;
  result.hook_configuration = hook_configuration;
  result.warmup_iterations = config.warmup;
  result.iterations = config.iterations;
  result.samples = config.samples;
  result.checksum = checksum;
  result.stats = Summarize(samples);
  return result;
}

auto JsonEscape(std::string_view input) -> std::string
{
  std::string out;
  out.reserve(input.size() + 8);
  for (const char ch : input)
  {
    switch (ch)
    {
      case '\\': out += "\\\\"; break;
      case '"': out += "\\\""; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default: out.push_back(ch); break;
    }
  }
  return out;
}

auto FormatDouble(double value) -> std::string
{
  std::array<char, 64> buffer{};
  std::snprintf(buffer.data(), buffer.size(), "%.4f", value);
  return buffer.data();
}

auto RenderText(const MeasurementConfig& config, const OsInfo& os,
                const std::string& cpu, const std::string& arch,
                const std::uint32_t logical_processors,
                const std::string& compiler,
                const std::vector<BenchmarkResult>& results) -> std::string
{
  std::string text;
  auto line = [&text](const std::string& value) -> void
  {
    text += value;
    text += '\n';
  };
  line("VeilHook " + CompiledVersion().ToString() + " benchmark report");
  line("========================================================");
  line("CPU model          : " + cpu);
  line("Architecture       : " + arch +
       " (logical processors: " + std::to_string(logical_processors) + ")");
  line("OS                 : " + os.name);
  line("OS version / build : " + os.version + " / " + os.build);
  line("Compiler           : " + compiler);
  line("Build mode         : " + std::string(veilhook_benchmarks::kBuildType));
  line("Library kind       : " +
       std::string(veilhook_benchmarks::kLibraryKind));
  line("Generator          : " + std::string(veilhook_benchmarks::kGenerator));
  line("Base CXX flags     : " + std::string(veilhook_benchmarks::kCxxFlags));
  line("Config CXX flags   : " +
       std::string(veilhook_benchmarks::kConfigFlags));
  line("ASan               : " +
       std::string(VEILHOOK_BENCH_ASAN != 0 ? "enabled" : "disabled"));
  line("Target             : controlled executable page, Win64 add(int,int)");
  line("Hook configuration : Safe coldpatch inline jump (all hook cases)");
  line(
      "Measurement method : steady_clock wall time per call over a tight "
      "loop; warmup + per-sample elapsed / iterations; sample stddev "
      "(n-1)");
  line("Iterations/sample  : " + std::to_string(config.iterations) +
       " (warmup " + std::to_string(config.warmup) + ", samples " +
       std::to_string(config.samples) + ")");
  line("");
  line(
      "name                      mean ns/call  median      min         max "
      "        stddev      calls/s        overhead ns  ratio");
  line(
      "------------------------  ------------  ----------  ----------  "
      "----------  ----------  -------------  -----------  -----");
  for (const auto& result : results)
  {
    std::array<char, 512> row{};
    std::snprintf(
        row.data(), row.size(),
        "%-24s  %12.3f  %10.3f  %10.3f  %10.3f  %10.3f  %13.0f  %11.3f  "
        "%5.2f",
        result.name.c_str(), result.stats.mean_ns, result.stats.median_ns,
        result.stats.min_ns, result.stats.max_ns, result.stats.stddev_ns,
        result.stats.calls_per_second, result.overhead_ns, result.ratio);
    line(row.data());
  }
  line("");
  line("Descriptions:");
  for (const auto& result : results)
  {
    line("  " + result.name + ": " + result.description + " | " +
         result.hook_configuration);
  }
  return text;
}

auto RenderJson(const MeasurementConfig& config, const OsInfo& os,
                const std::string& cpu, const std::string& arch,
                const std::uint32_t logical_processors,
                const std::string& compiler,
                const std::vector<BenchmarkResult>& results) -> std::string
{
  std::string json;
  auto field = [&json](const char* key, const std::string& value,
                       bool comma = true) -> void
  {
    json += "    \"";
    json += key;
    json += "\": \"";
    json += JsonEscape(value);
    json += "\"";
    if (comma) { json += ","; }
    json += "\n";
  };
  auto number = [&json](const char* key, double value,
                        bool comma = true) -> void
  {
    json += "    \"";
    json += key;
    json += "\": ";
    json += FormatDouble(value);
    if (comma) { json += ","; }
    json += "\n";
  };
  auto integer = [&json](const char* key, std::uint64_t value,
                         bool comma = true) -> void
  {
    json += "    \"";
    json += key;
    json += "\": ";
    json += std::to_string(value);
    if (comma) { json += ","; }
    json += "\n";
  };

  json += "{\n";
  json += "  \"schema\": \"veilhook-benchmark-v1\",\n";
  field("veilhook_version", CompiledVersion().ToString());
  field("cpu_model", cpu);
  field("architecture", arch);
  json += "    \"logical_processors\": " + std::to_string(logical_processors) +
          ",\n";
  field("os_name", os.name);
  field("os_version", os.version);
  field("os_build", os.build);
  field("compiler", compiler);
  field("compiler_name", std::string(kCompilerName));
  field("compiler_version", std::string(kCompilerVersion));
  field("build_mode", std::string(veilhook_benchmarks::kBuildType));
  field("base_cxx_flags", std::string(veilhook_benchmarks::kCxxFlags));
  field("config_cxx_flags", std::string(veilhook_benchmarks::kConfigFlags));
  field("library_kind", std::string(veilhook_benchmarks::kLibraryKind));
  field("generator", std::string(veilhook_benchmarks::kGenerator));
  json += std::string("    \"asan\": ") +
          (VEILHOOK_BENCH_ASAN != 0 ? "true" : "false") + ",\n";
  field("target", "controlled executable page, Win64 add(int,int)");
  field("hook_configuration",
        "Safe coldpatch inline jump (all hook cases); Win64 ABI");
  field("measurement_method",
        "steady_clock wall time per call over a tight loop; warmup then "
        "per-sample elapsed/iterations; sample stddev (n-1)");
  integer("warmup_iterations", config.warmup);
  integer("iterations_per_sample", config.iterations);
  integer("samples", config.samples);
  json += "  \"results\": [\n";
  for (std::size_t i = 0; i < results.size(); ++i)
  {
    const auto& result = results[i];
    json += "    {\n";
    field("name", result.name);
    field("description", result.description);
    field("hook_configuration", result.hook_configuration);
    integer("warmup_iterations", result.warmup_iterations);
    integer("iterations_per_sample", result.iterations);
    integer("samples", result.samples);
    integer("checksum", result.checksum);
    number("mean_ns_per_call", result.stats.mean_ns);
    number("median_ns_per_call", result.stats.median_ns);
    number("min_ns_per_call", result.stats.min_ns);
    number("max_ns_per_call", result.stats.max_ns);
    number("variance_ns2", result.stats.variance_ns2);
    number("stddev_ns_per_call", result.stats.stddev_ns);
    number("calls_per_second", result.stats.calls_per_second);
    number("overhead_vs_baseline_ns", result.overhead_ns);
    number("ratio_vs_baseline", result.ratio);
    json += "      \"samples_ns_per_call\": [";
    for (std::size_t s = 0; s < result.stats.samples_ns.size(); ++s)
    {
      if (s != 0) { json += ", "; }
      json += FormatDouble(result.stats.samples_ns[s]);
    }
    json += "]\n";
    json += "    }";
    if (i + 1 < results.size()) { json += ","; }
    json += "\n";
  }
  json += "  ]\n";
  json += "}\n";
  return json;
}

struct Options
{
  MeasurementConfig measurement;
  std::string json_path;
  std::string text_path;
};

auto ParseOptions(int argc, char** argv) -> std::optional<Options>
{
  Options options;
  auto parse_u64 = [](const char* text, std::uint64_t& out) -> bool
  {
    if (text == nullptr || *text == '\0') { return false; }
    char* end = nullptr;
    const auto value = std::strtoull(text, &end, 10);
    if (end == text || end == nullptr || *end != '\0' || value == 0 ||
        value > kMaxIterations)
    {
      return false;
    }
    out = static_cast<std::uint64_t>(value);
    return true;
  };

  for (int i = 1; i < argc; ++i)
  {
    const std::string_view arg(argv[i]);
    const bool has_value = i + 1 < argc;
    if (arg == "--iterations" && has_value)
    {
      if (!parse_u64(argv[++i], options.measurement.iterations))
      {
        return std::nullopt;
      }
    }
    else if (arg == "--warmup" && has_value)
    {
      if (!parse_u64(argv[++i], options.measurement.warmup))
      {
        return std::nullopt;
      }
    }
    else if (arg == "--samples" && has_value)
    {
      if (!parse_u64(argv[++i], options.measurement.samples) ||
          options.measurement.samples > 1000U)
      {
        return std::nullopt;
      }
    }
    else if (arg == "--json" && has_value) { options.json_path = argv[++i]; }
    else if (arg == "--text" && has_value) { options.text_path = argv[++i]; }
    else
    {
      return std::nullopt;
    }
  }
  if (options.measurement.warmup > kMaxIterations) { return std::nullopt; }
  return options;
}

auto WriteFile(const std::string& path, const std::string& content) -> bool
{
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file) { return false; }
  file.write(content.data(), static_cast<std::streamsize>(content.size()));
  return file.good();
}

}  // namespace

auto RunBenchmarks(int argc, char** argv) -> int
{
  const auto options = ParseOptions(argc, argv);
  if (!options)
  {
    std::println(
        "usage: veilhook_benchmarks [--iterations N] [--warmup N] "
        "[--samples N] [--json PATH] [--text PATH]");
    return 2;
  }

  auto memory = CreatePlatformMemoryOperations();
  if (memory == nullptr)
  {
    std::println("failed to create the platform memory backend");
    return 1;
  }
  auto page = MakeTargetPage(*memory);
  if (!page)
  {
    std::println("failed to create target page: {}", page.error().ToString());
    return 1;
  }
  const std::uintptr_t target = page->address;

  SYSTEM_INFO system_info{};
  ::GetNativeSystemInfo(&system_info);
  const auto logical_processors = system_info.dwNumberOfProcessors;
  const auto os = QueryOsInfo();
  const auto cpu = CpuBrand();
  const auto arch =
      std::string(platform::Name(platform::CurrentArchitecture()));
  const auto compiler = CompilerString();

  std::vector<BenchmarkResult> results;
  const auto& measurement = options->measurement;

  // 1. Baseline: direct call, no hook installed.
  results.push_back(RunCase("baseline", "direct call to target page (no hook)",
                            "none (unhooked baseline)", measurement,
                            [target](int a, int b) -> int
                            { return CallAdd(target, a, b); }));

  // 2. Function hook, direct non-capturing detour.
  {
    auto built = HookBuilder{}
                     .source<AddFn>(target)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(&DetourAdd))
                     .build();
    if (!built)
    {
      std::println("build failed (function_hook_direct): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    if (auto enabled = EnableHook(guard.Get()); !enabled)
    {
      std::println("enable failed (function_hook_direct): {}",
                   enabled.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "function_hook_direct",
        "Safe coldpatch function hook, function-pointer detour",
        "coldpatch inline jump, Safe, direct dispatch", measurement,
        [target](int a, int b) -> int { return CallAdd(target, a, b); }));
  }

  // 3. Function hook, capturing lambda.
  {
    const std::array<int, 1> bias = {1000};
    auto built = HookBuilder{}
                     .source<AddFn>(target)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook([bias](int a, int b) -> int
                                                { return a + b + bias[0]; }))
                     .build();
    if (!built)
    {
      std::println("build failed (function_hook_capturing): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    if (auto enabled = EnableHook(guard.Get()); !enabled)
    {
      std::println("enable failed (function_hook_capturing): {}",
                   enabled.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "function_hook_capturing",
        "Safe coldpatch function hook, capturing lambda detour",
        "coldpatch inline jump, Safe, owned capturing dispatch", measurement,
        [target](int a, int b) -> int { return CallAdd(target, a, b); }));
  }

  // 4. Function hook with HookContext and call_original().
  {
    auto built = HookBuilder{}
                     .source<AddFn>(target)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(
                         [](int a, int b, const HookContext<AddSig>& ctx) -> int
                         { return ctx.call_original(a, b) + 1; }))
                     .build();
    if (!built)
    {
      std::println("build failed (function_hook_context): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    if (auto enabled = EnableHook(guard.Get()); !enabled)
    {
      std::println("enable failed (function_hook_context): {}",
                   enabled.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "function_hook_context",
        "Safe coldpatch function hook, HookContext + call_original()",
        "coldpatch inline jump, Safe, owned context dispatch + trampoline",
        measurement,
        [target](int a, int b) -> int { return CallAdd(target, a, b); }));
  }

  // 5. Generated-code hook (AsmJit CodeBuilder).
  {
    auto built = HookBuilder{}
                     .source<AddFn>(target)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateCodeHook(
                         [](CodeBuilder& cb) -> void
                         {
                           (void)cb.mov(asmjit::x86::eax, asmjit::x86::ecx);
                           (void)cb.add(asmjit::x86::eax, asmjit::x86::edx);
                           (void)cb.inc(asmjit::x86::eax);
                           cb.ret();
                         }))
                     .build();
    if (!built)
    {
      std::println("build failed (generated_code): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    if (auto enabled = EnableHook(guard.Get()); !enabled)
    {
      std::println("enable failed (generated_code): {}",
                   enabled.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "generated_code",
        "Safe coldpatch generated-code hook (AsmJit CodeBuilder body)",
        "coldpatch inline jump, Safe, generated code dispatch", measurement,
        [target](int a, int b) -> int { return CallAdd(target, a, b); }));
  }

  // 6. Register-context hook (saved-context callback + trampoline resume).
  {
    auto built =
        HookBuilder{}
            .source<AddFn>(target)
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateRegisterHook([](RegMutable& reg) -> void
                                       { reg.rcx() = reg.rcx().value() + 1U; }))
            .build();
    if (!built)
    {
      std::println("build failed (register_hook): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    if (auto enabled = EnableHook(guard.Get()); !enabled)
    {
      std::println("enable failed (register_hook): {}",
                   enabled.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "register_hook",
        "Safe coldpatch register-context hook (saved GPR callback)",
        "coldpatch inline jump, Safe, register-context dispatch + trampoline",
        measurement,
        [target](int a, int b) -> int { return CallAdd(target, a, b); }));
  }

  // 7. Original trampoline view call (GetOriginal) with a hook registered.
  {
    auto built = HookBuilder{}
                     .source<AddFn>(target)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(&DetourAdd))
                     .build();
    if (!built)
    {
      std::println("build failed (trampoline_original): {}",
                   built.error().ToString());
      return 1;
    }
    const HookGuard guard(*built);
    auto original = GetOriginal<AddSig>(guard.Get());
    if (!original)
    {
      std::println("GetOriginal failed (trampoline_original): {}",
                   original.error().ToString());
      return 1;
    }
    results.push_back(RunCase(
        "trampoline_original",
        "GetOriginal<Fn> trampoline view call (hook prepared, disabled)",
        "coldpatch inline jump, Safe, direct dispatch (prepared/disabled)",
        measurement,
        [view = *original](int a, int b) -> int { return view(a, b); }));
  }

  const auto baseline_mean = results.front().stats.mean_ns;
  for (auto& result : results)
  {
    result.overhead_ns = result.stats.mean_ns - baseline_mean;
    result.ratio =
        baseline_mean > 0.0 ? result.stats.mean_ns / baseline_mean : 0.0;
  }

  const auto text = RenderText(measurement, os, cpu, arch, logical_processors,
                               compiler, results);
  const auto json = RenderJson(measurement, os, cpu, arch, logical_processors,
                               compiler, results);

  std::fputs(text.c_str(), stdout);
  if (!options->text_path.empty() && !WriteFile(options->text_path, text))
  {
    std::println("failed to write text report: {}", options->text_path);
    return 1;
  }
  if (!options->json_path.empty() && !WriteFile(options->json_path, json))
  {
    std::println("failed to write JSON report: {}", options->json_path);
    return 1;
  }
  return 0;
}

auto main(int argc, char** argv) -> int
{
  try
  {
    return RunBenchmarks(argc, argv);
  }
  catch (const std::exception& error)
  {
    std::fputs("benchmark failed: ", stderr);
    std::fputs(error.what(), stderr);
    std::fputs("\n", stderr);
    return 1;
  }
  catch (...)
  {
    std::fputs("benchmark failed: unknown exception\n", stderr);
    return 1;
  }
}
