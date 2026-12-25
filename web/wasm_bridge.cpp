#include "lnk_core.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace lnk_wasm {

inline std::string parseLnkJson(const uint8_t *data, size_t size,
                                int codePage = 1252,
                                const std::string &fileName = {}) {
  lnk_core::ParseOptions opts;
  opts.codePage = codePage > 0 ? codePage : 1252;
  opts.fileName = fileName;
  auto report = lnk_core::parse(data, size, opts);
  return lnk_core::reportToJson(report);
}

inline std::string parseLnkJson(const std::vector<uint8_t> &bytes,
                                int codePage = 1252,
                                const std::string &fileName = {}) {
  return parseLnkJson(bytes.data(), bytes.size(), codePage, fileName);
}

inline std::vector<uint8_t> generateLnkBytes(const std::string &json) {
  auto shortcut = lnk_core::shortcutFromJson(json);
  return lnk_core::generate(std::move(shortcut));
}

} // namespace lnk_wasm

#ifdef __EMSCRIPTEN__
#include <emscripten/bind.h>
#include <emscripten/emscripten.h>
#include <emscripten/val.h>

namespace {

std::string embindParseLnkJson(const emscripten::val &inputBytes, int codePage,
                               const std::string &fileName) {
  auto vec = emscripten::convertJSArrayToNumberVector<uint8_t>(inputBytes);
  return lnk_wasm::parseLnkJson(vec, codePage, fileName);
}

std::string embindParseLnkJson2(const emscripten::val &inputBytes,
                                int codePage) {
  return embindParseLnkJson(inputBytes, codePage, {});
}

emscripten::val embindGenerateLnkBytes(const std::string &json) {
  auto bytes = lnk_wasm::generateLnkBytes(json);
  emscripten::val uint8Array =
      emscripten::val::global("Uint8Array").new_(bytes.size());
  emscripten::val memView = emscripten::val(
      emscripten::typed_memory_view(bytes.size(), bytes.data()));
  uint8Array.call<void>("set", memView);
  return uint8Array;
}

} // namespace

EMSCRIPTEN_BINDINGS(lnk_core_module) {
  emscripten::function("parseLnkJson", &embindParseLnkJson2);
  emscripten::function("parseLnkJsonWithName", &embindParseLnkJson);
  emscripten::function("generateLnkBytes", &embindGenerateLnkBytes);
}

extern "C" {

EMSCRIPTEN_KEEPALIVE
char *lnk_parse_json(const uint8_t *data, size_t size, int codePage) {
  try {
    std::string json = lnk_wasm::parseLnkJson(data, size, codePage);
    char *buf = static_cast<char *>(std::malloc(json.size() + 1));
    if (!buf)
      return nullptr;
    std::memcpy(buf, json.data(), json.size() + 1);
    return buf;
  } catch (const std::exception &e) {
    std::string err =
        std::string("{\"error\":") + lnk_core::jsonEscape(e.what()) + "}";
    char *buf = static_cast<char *>(std::malloc(err.size() + 1));
    if (!buf)
      return nullptr;
    std::memcpy(buf, err.data(), err.size() + 1);
    return buf;
  }
}

EMSCRIPTEN_KEEPALIVE
uint8_t *lnk_generate_bytes(const char *json, size_t *outSize) {
  if (outSize)
    *outSize = 0;
  try {
    auto bytes = lnk_wasm::generateLnkBytes(json ? std::string(json) : "{}");
    uint8_t *buf = static_cast<uint8_t *>(std::malloc(bytes.size()));
    if (!buf)
      return nullptr;
    std::memcpy(buf, bytes.data(), bytes.size());
    if (outSize)
      *outSize = bytes.size();
    return buf;
  } catch (...) {
    return nullptr;
  }
}

EMSCRIPTEN_KEEPALIVE
void lnk_free(void *ptr) { std::free(ptr); }

} // extern "C"
#endif // __EMSCRIPTEN__

#ifdef LNK_CORE_SELF_TEST
#include <iostream>

namespace {

int gFailures = 0;

void check(bool cond, const char *msg) {
  if (!cond) {
    std::cerr << "[FAIL] " << msg << "\n";
    ++gFailures;
  } else {
    std::cout << "[PASS] " << msg << "\n";
  }
}

void appendLe16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xFF));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}

void appendLe32(std::vector<uint8_t> &v, uint32_t x) {
  for (int i = 0; i < 4; ++i)
    v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFF));
}

void appendLe64(std::vector<uint8_t> &v, uint64_t x) {
  for (int i = 0; i < 8; ++i)
    v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFF));
}

// Build a synthetic TrackerDataBlock (0xa0000003) with a known UUIDv1
std::vector<uint8_t> makeTrackerBlock(const std::string &machineId) {
  std::vector<uint8_t> b;
  appendLe32(b, 96);          // BlockSize
  appendLe32(b, 0xa0000003U); // BlockSignature
  appendLe32(b, 88);          // Length
  appendLe32(b, 0);           // Version
  // 16-byte MachineID
  for (size_t i = 0; i < 16; ++i)
    b.push_back(i < machineId.size() ? static_cast<uint8_t>(machineId[i]) : 0);

  // Build UUIDv1 for exact timestamp 2024-06-15T12:30:45.123Z
  // Unix ms = 1718454645123 -> 100ns since 1582-10-15:
  // (1718454645123 + 12219292800000) * 10000 = 139377474451230000ULL
  const uint64_t ts100ns = (1718454645123ULL + 12219292800000ULL) * 10000ULL;
  auto pushUuidV1 = [&](uint64_t ts, uint16_t clk,
                        std::array<uint8_t, 6> mac) {
    uint32_t d1 = static_cast<uint32_t>(ts & 0xFFFFFFFFULL);
    uint16_t d2 = static_cast<uint16_t>((ts >> 32) & 0xFFFFU);
    uint16_t d3 = static_cast<uint16_t>(((ts >> 48) & 0x0FFFU) | 0x1000U);
    appendLe32(b, d1);
    appendLe16(b, d2);
    appendLe16(b, d3);
    b.push_back(static_cast<uint8_t>(0x80U | ((clk >> 8) & 0x3FU)));
    b.push_back(static_cast<uint8_t>(clk & 0xFFU));
    for (uint8_t m : mac)
      b.push_back(m);
  };

  // DroidVolume (v4 dummy)
  for (int i = 0; i < 16; ++i)
    b.push_back(static_cast<uint8_t>(i + 1));
  // DroidObject (UUIDv1, MAC = 00:50:56:c0:00:08, clk = 0x1234)
  pushUuidV1(ts100ns, 0x1234, {0x00, 0x50, 0x56, 0xc0, 0x00, 0x08});
  // BirthVolume (v4 dummy)
  for (int i = 0; i < 16; ++i)
    b.push_back(static_cast<uint8_t>(i + 1));
  // BirthObject (same UUIDv1)
  pushUuidV1(ts100ns, 0x1234, {0x00, 0x50, 0x56, 0xc0, 0x00, 0x08});
  return b;
}

// Build a .lnk containing a Shell Item with 0xbeef0004 v8 extension + MFT ref
std::vector<uint8_t> makeBeef0004Lnk() {
  std::vector<uint8_t> out(lnk_core::kSignature.begin(),
                           lnk_core::kSignature.end());
  appendLe32(out, 0x81U); // HasLinkTargetIDList | IsUnicode
  appendLe32(out, 0x20U); // Archive
  out.resize(56, 0);
  appendLe32(out, 0); // iconIndex
  appendLe32(out, 1); // show
  appendLe16(out, 0); // hotKey
  out.resize(76, 0);

  // Build IDList: Root + Drive C:\ + File entry with 0xbeef0004 v8
  std::vector<uint8_t> list;
  static constexpr uint8_t kRoot[] = {0x14, 0x00, 0x1f, 0x50, 0xe0, 0x4f, 0xd0,
                                      0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8,
                                      0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d};
  list.insert(list.end(), kRoot, kRoot + sizeof(kRoot));
  appendLe16(list, 25);
  list.push_back(0x2f);
  list.push_back('C');
  list.push_back(':');
  list.push_back('\\');
  list.insert(list.end(), 19, 0);

  // File entry item: short name "REPORT~1.PDF", extension 0xbeef0004 v8
  std::vector<uint8_t> ext;
  // Placeholder size
  appendLe16(ext, 0);
  appendLe16(ext, 8);           // version 8
  appendLe32(ext, 0xbeef0004U); // signature
  // Created DOS: 2024-03-10 09:15:20 -> date=((44<<9)|(3<<5)|10)=0x586A, time=((9<<11)|(15<<5)|10)=0x49EA
  appendLe16(ext, 0x586AU);
  appendLe16(ext, 0x49EAU);
  // Accessed DOS: 2024-03-11 10:20:30 -> date=((44<<9)|(3<<5)|11)=0x586B, time=((10<<11)|(20<<5)|15)=0x528F
  appendLe16(ext, 0x586BU);
  appendLe16(ext, 0x528FU);
  appendLe32(ext, 0x2a); // unknown/offset
  // Offset 20: MFT ref = Entry #42424 (seq 7)
  uint64_t mftRaw = (uint64_t(7) << 48) | 42424ULL;
  appendLe64(ext, mftRaw);
  // Offset 28..35 (8 bytes unknown)
  appendLe64(ext, 0);
  // Offset 36: localized string size (0 = none)
  appendLe16(ext, 0);
  // Offset 38: v8 extra 4 bytes
  appendLe32(ext, 0);
  // Offset 42: UTF-16LE long name "Quarterly Report 2024.pdf\0"
  std::string longName = "Quarterly Report 2024.pdf";
  for (char c : longName)
    appendLe16(ext, static_cast<uint16_t>(c));
  appendLe16(ext, 0);
  appendLe16(ext, 0); // first extension offset
  ext[0] = static_cast<uint8_t>(ext.size() & 0xFF);
  ext[1] = static_cast<uint8_t>((ext.size() >> 8) & 0xFF);

  std::vector<uint8_t> item;
  appendLe16(item, 0); // size placeholder
  item.push_back(0x32); // ASCII file entry
  item.push_back(0);
  appendLe32(item, 12345);
  appendLe16(item, 0x586AU); // modified date
  appendLe16(item, 0x49EAU); // modified time
  appendLe16(item, 0x20);
  std::string shortName = "REPORT~1.PDF";
  item.insert(item.end(), shortName.begin(), shortName.end());
  item.push_back(0);
  if (item.size() % 2 != 0)
    item.push_back(0);
  item.insert(item.end(), ext.begin(), ext.end());
  item[0] = static_cast<uint8_t>(item.size() & 0xFF);
  item[1] = static_cast<uint8_t>((item.size() >> 8) & 0xFF);

  list.insert(list.end(), item.begin(), item.end());
  appendLe16(list, 0); // list terminator

  appendLe16(out, static_cast<uint16_t>(list.size()));
  out.insert(out.end(), list.begin(), list.end());
  appendLe32(out, 0); // extra data terminator
  return out;
}

} // namespace

int main() {
  using namespace lnk_core;

  // 1. Drive shortcut round-trip (including runAsAdmin + hotkey + show)
  {
    Shortcut s;
    s.target = R"(C:\Windows\System32\notepad.exe)";
    s.workingDir = R"(C:\Notes)";
    s.arguments = R"("Weekly notes.txt")";
    s.description = "Weekly notes";
    s.icon = R"(C:\Windows\System32\notepad.exe)";
    s.iconIndex = -2;
    s.show = 3;
    s.hotKey = 0x064E; // Ctrl + Alt + N
    s.runAsAdmin = true;

    auto bytes = generate(s);
    auto r = parse(bytes);
    check(r.link.target == s.target, "Drive target round-trip");
    check(r.link.workingDir == s.workingDir, "Drive workingDir round-trip");
    check(r.link.arguments == s.arguments, "Drive arguments round-trip");
    check(r.link.description == s.description, "Drive description round-trip");
    check(r.link.icon == s.icon && r.link.iconIndex == -2,
          "Drive icon & iconIndex round-trip");
    check(r.link.show == 3 && r.link.hotKey == 0x064E,
          "Drive show mode & hotkey round-trip");
    check(r.link.runAsAdmin && (r.flags & 0x2000U),
          "RunAsAdmin flag round-trip");
    check(formatHotKey(r.link.hotKey) == "Ctrl + Alt + N",
          "formatHotKey Ctrl + Alt + N");
    check(r.fileSha256.size() == 64, "SHA-256 hex length is 64");
  }

  // 2. Relative & UNC & %ENV% round-trips
  {
    Shortcut rel;
    rel.target = R"(..\Docs\Report.pdf)";
    auto rRel = parse(generate(rel));
    check(rRel.link.target == rel.target &&
              rRel.sources.relativePath == rel.target,
          "Relative path round-trip");
    check(rRel.audit.level == RiskLevel::Clean && rRel.audit.score == 0,
          "Benign relative shortcut audits Clean");

    Shortcut unc;
    unc.target = R"(\\fileserver\shared\Q4\Budget.xlsx)";
    auto rUnc = parse(generate(unc));
    check(rUnc.link.target == unc.target, "UNC path round-trip");

    Shortcut env;
    env.target = R"(%SystemRoot%\System32\notepad.exe)";
    env.icon = R"(%SystemRoot%\System32\notepad.exe)";
    auto envBytes = generate(env);
    auto rEnv = parse(envBytes);
    check(rEnv.link.target == env.target &&
              rEnv.sources.envTarget == env.target,
          "%ENV% target round-trip via EnvironmentVariableDataBlock");
    check(rEnv.sources.envIcon == env.icon,
          "%ENV% icon round-trip via IconEnvironmentDataBlock");
    check((rEnv.flags & 0x02000200U) == 0x02000200U,
          "HasExpString & PreferEnvironmentPath flags set");
  }

  // 3. TrackerDataBlock UUIDv1 MAC & timestamp + Trailing PE overlay
  {
    Shortcut s;
    s.target = R"(C:\Windows\System32\notepad.exe)";
    auto bytes = generate(s);
    // Remove 4-byte terminal block, append TrackerDataBlock, re-add terminal, append PE overlay
    bytes.resize(bytes.size() - 4);
    auto tracker = makeTrackerBlock("WORKSTATION-01");
    bytes.insert(bytes.end(), tracker.begin(), tracker.end());
    appendLe32(bytes, 0);
    const size_t overlayStart = bytes.size();
    const std::string fakePe = "MZ\x90\x00\x03\x00\x00\x00PE_PAYLOAD_TEST";
    bytes.insert(bytes.end(), fakePe.begin(), fakePe.end());

    auto r = parse(bytes);
    check(r.tracker.valid && r.tracker.machineId == "WORKSTATION-01",
          "Tracker machineId extracted");
    check(r.tracker.macAddress == "00:50:56:c0:00:08",
          "Tracker UUIDv1 MAC address extracted");
    check(r.tracker.createdUtc == "2024-06-15T12:30:45.123Z",
          "Tracker UUIDv1 exact UTC timestamp decoded");
    check(r.tracker.clockSequence == 0x1234,
          "Tracker UUIDv1 clockSequence decoded");
    check(r.trailingOffset == static_cast<int64_t>(overlayStart) &&
              r.trailingSize == fakePe.size(),
          "Trailing overlay offset & size detected");
    check(r.overlayMagic == "PE Executable (MZ)",
          "Trailing overlay PE (MZ) magic detected");
    check(r.overlaySha256.size() == 64, "Trailing overlay SHA-256 computed");
  }

  // 4. Shell Item 0xbeef0004 MFT reference & DOS timestamps
  {
    auto bytes = makeBeef0004Lnk();
    auto r = parse(bytes);
    check(r.link.target == R"(C:\Quarterly Report 2024.pdf)",
          "0xbeef0004 long name reconstructed");
    bool sawMft = false, sawCreated = false;
    for (const auto &sec : r.sections) {
      for (const auto &f : sec.fields) {
        if (f.name == "MFT reference" && f.value == "Entry #42424 (seq 7)")
          sawMft = true;
        if (f.name == "Extension created" && f.value == "2024-03-10T09:15:20")
          sawCreated = true;
      }
    }
    check(sawMft, "0xbeef0004 MFT file reference decoded");
    check(sawCreated, "0xbeef0004 DOS creation timestamp decoded");
  }

  // 5. Security analyzer: CVE-2025-9491 + LOLBin + NTLM icon + Masquerade + Target Mismatch
  {
    Shortcut mal;
    mal.target = R"(C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)";
    mal.arguments = std::string(120, ' ') +
                    "-w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA";
    mal.icon = R"(\\10.10.10.5\share\invoice.ico)";
    mal.show = 7;

    auto bytes = generate(mal);
    // Inject conflicting EnvironmentVariableDataBlock pointing to calc.exe for TARGET_MISMATCH
    bytes.resize(bytes.size() - 4);
    auto eb = detail::envExtraBlock(0xa0000001U, R"(%SystemRoot%\System32\calc.exe)");
    bytes.insert(bytes.end(), eb.begin(), eb.end());
    appendLe32(bytes, 0);

    ParseOptions opts;
    opts.fileName = "Q4_Invoice.pdf.lnk";
    auto r = parse(bytes, opts);

    auto hasRule = [&](const std::string &id) {
      return std::any_of(r.audit.findings.begin(), r.audit.findings.end(),
                         [&](const Finding &f) { return f.ruleId == id; });
    };
    check(r.audit.level == RiskLevel::Critical, "Malicious sample rated Critical");
    check(hasRule("CVE-2025-9491"), "Detects CVE-2025-9491 argument padding");
    check(hasRule("LOLBIN_EXEC"), "Detects LOLBin powershell.exe");
    check(hasRule("OBFUSCATED_ARGS"), "Detects Base64 -enc obfuscation");
    check(hasRule("HIDDEN_WINDOW"), "Detects minimized window with LOLBin");
    check(hasRule("NTLM_ICON_LEAK"), "Detects remote UNC NTLM icon leak");
    check(hasRule("ICON_MASQUERADE"), "Detects double-extension masquerade");
    check(hasRule("TARGET_MISMATCH"), "Detects LinkInfo vs EnvTarget mismatch");
  }

  // 6. WASM bridge JSON round-trip & malformed input rejection
  {
    std::string reqJson =
        R"({"target":"C:\\Tools\\app.exe","arguments":"--flag \"hi\"","workingDir":"C:\\Tools","description":"Test App","icon":"C:\\Tools\\app.exe","iconIndex":1,"show":1,"hotKey":1601,"directory":false,"runAsAdmin":true})";
    auto bytes = lnk_wasm::generateLnkBytes(reqJson);
    auto outJson = lnk_wasm::parseLnkJson(bytes, 1252, "test.lnk");
    check(outJson.find(R"("target":"C:\\Tools\\app.exe")") != std::string::npos,
          "JSON bridge generate->parse target matches");
    check(outJson.find(R"("runAsAdmin":true)") != std::string::npos,
          "JSON bridge runAsAdmin matches");
    check(outJson.find(R"("sections":[)") != std::string::npos,
          "JSON bridge emits sections with byte spans");

    bool threw = false;
    try {
      std::vector<uint8_t> bad = {0x00, 0x01, 0x02};
      (void)lnk_core::parse(bad);
    } catch (const std::invalid_argument &) {
      threw = true;
    }
    check(threw, "Malformed/truncated bytes safely rejected");
  }

  if (gFailures > 0) {
    std::cerr << "\nFAILED: " << gFailures << " check(s) failed.\n";
    return 1;
  }
  std::cout << "\nALL C++20 LNK_CORE SELF-TESTS PASSED!\n";
  return 0;
}
#endif // LNK_CORE_SELF_TEST
