#pragma once

// LnkAssistant Core — Pure C++20 header-only MS-SHLLINK parser, generator,
// forensic decoder, static risk analyzer, and JSON serializer.
// Zero external dependencies (C++20 standard library only).

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lnk_core {

struct ByteSpan {
  int64_t offset = -1;
  int64_t length = 0;

  bool valid() const { return offset >= 0 && length > 0; }
  bool contains(int64_t pos) const {
    return valid() && pos >= offset && pos < offset + length;
  }
};

struct Shortcut {
  std::string target;
  std::string description;
  std::string workingDir;
  std::string arguments;
  std::string icon;
  int32_t iconIndex = 0;
  uint32_t show = 1;
  uint16_t hotKey = 0;
  bool directory = false;
  bool runAsAdmin = false;
};

struct Field {
  std::string name;
  std::string value;
  ByteSpan span;
};

struct Section {
  std::string title;
  std::string category; // header, idlist, linkinfo, strings, extradata, overlay
  std::vector<Field> fields;
  ByteSpan span;

  void add(std::string name, std::string value, ByteSpan byteSpan = {}) {
    fields.push_back({std::move(name), std::move(value), byteSpan});
  }
};

struct TargetSources {
  std::string linkInfo;
  std::string idList;
  std::string relativePath;
  std::string envTarget;
  std::string envIcon;
};

struct UuidV1Info {
  bool isV1 = false;
  std::string macAddress;
  bool multicastOrLocal = false;
  std::string timestampUtc;
  uint16_t clockSequence = 0;
};

struct TrackerInfo {
  std::string machineId;
  std::string droidVolume;
  std::string droidObject;
  std::string birthVolume;
  std::string birthObject;
  std::string macAddress;
  std::string birthMacAddress;
  std::string createdUtc;
  std::string birthCreatedUtc;
  int clockSequence = -1;
  bool valid = false;
};

enum class RiskLevel { Clean = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

inline std::string riskLevelName(RiskLevel level) {
  switch (level) {
  case RiskLevel::Clean:
    return "Clean";
  case RiskLevel::Low:
    return "Low";
  case RiskLevel::Medium:
    return "Medium";
  case RiskLevel::High:
    return "High";
  case RiskLevel::Critical:
    return "Critical";
  }
  return "Unknown";
}

struct Finding {
  RiskLevel severity = RiskLevel::Low;
  std::string ruleId;
  std::string title;
  std::string detail;
};

struct AuditReport {
  RiskLevel level = RiskLevel::Clean;
  int score = 0;
  std::vector<Finding> findings;
};

struct Report {
  Shortcut link;
  std::vector<Section> sections;
  uint32_t flags = 0;
  uint32_t attributes = 0;
  uint32_t targetSize = 0;
  std::string createdUtc;
  std::string accessedUtc;
  std::string modifiedUtc;
  std::string fileSha256;
  size_t fileSize = 0;
  int64_t trailingOffset = -1;
  size_t trailingSize = 0;
  std::string overlayMagic;
  std::string overlaySha256;
  TargetSources sources;
  TrackerInfo tracker;
  AuditReport audit;
  std::string effectiveCmd;
};

struct ParseOptions {
  int codePage = 1252;
  int maxMiB = 16;
  std::string fileName;
};

inline constexpr std::array<uint8_t, 20> kSignature = {
    0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46};

namespace detail {

inline void require(bool ok,
                    const char *message =
                        "Truncated or invalid shortcut structure.") {
  if (!ok)
    throw std::invalid_argument(message);
}

inline std::string toLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s)
    out.push_back(static_cast<char>(std::tolower(c)));
  return out;
}

inline std::string trimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start])))
    ++start;
  size_t end = s.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(s[end - 1])))
    --end;
  return std::string(s.substr(start, end - start));
}

inline std::string hex32(uint32_t n) {
  std::ostringstream oss;
  oss << "0x" << std::hex << std::nouppercase << std::setw(8)
      << std::setfill('0') << n;
  return oss.str();
}

inline std::string hex16(uint16_t n) {
  std::ostringstream oss;
  oss << "0x" << std::hex << std::nouppercase << std::setw(4)
      << std::setfill('0') << n;
  return oss.str();
}

inline std::string hexBytes(const uint8_t *data, size_t len,
                            const char *sep = "") {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * (2 + std::strlen(sep)));
  for (size_t i = 0; i < len; ++i) {
    if (i > 0 && sep[0] != '\0')
      out += sep;
    out.push_back(kDigits[(data[i] >> 4) & 0xF]);
    out.push_back(kDigits[data[i] & 0xF]);
  }
  return out;
}

// Pure C++20 SHA-256 (FIPS 180-4)
inline std::string sha256Hex(const uint8_t *data, size_t len) {
  static constexpr uint32_t kK[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

  auto rotr = [](uint32_t x, uint32_t n) -> uint32_t {
    return (x >> n) | (x << (32 - n));
  };

  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

  auto processBlock = [&](const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (uint32_t(block[i * 4]) << 24) |
             (uint32_t(block[i * 4 + 1]) << 16) |
             (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t temp1 = hh + S1 + ch + kK[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t temp2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };

  size_t fullBlocks = len / 64;
  for (size_t i = 0; i < fullBlocks; ++i)
    processBlock(data + i * 64);

  uint8_t tail[128] = {};
  size_t rem = len % 64;
  if (rem > 0)
    std::memcpy(tail, data + fullBlocks * 64, rem);
  tail[rem] = 0x80;
  size_t padBlocks = (rem + 1 + 8 <= 64) ? 1 : 2;
  uint64_t bitLen = static_cast<uint64_t>(len) * 8ULL;
  size_t lenPos = padBlocks * 64 - 8;
  for (int i = 0; i < 8; ++i)
    tail[lenPos + i] = static_cast<uint8_t>((bitLen >> (56 - i * 8)) & 0xFF);
  for (size_t b = 0; b < padBlocks; ++b)
    processBlock(tail + b * 64);

  uint8_t digest[32];
  for (int i = 0; i < 8; ++i) {
    digest[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFF);
    digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFF);
    digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFF);
    digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFF);
  }
  return hexBytes(digest, 32);
}

// Convert Unix milliseconds (can be negative before 1970) to ISO-8601 UTC string
inline std::string unixMsToIsoUtc(int64_t ms) {
  int64_t secs = ms / 1000;
  int64_t remMs = ms % 1000;
  if (remMs < 0) {
    remMs += 1000;
    --secs;
  }
  int64_t days = secs / 86400;
  int64_t remSecs = secs % 86400;
  if (remSecs < 0) {
    remSecs += 86400;
    --days;
  }
  // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian)
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  uint64_t doe = static_cast<uint64_t>(z - era * 146097);
  uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = static_cast<int64_t>(yoe) + era * 400;
  uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  uint64_t mp = (5 * doy + 2) / 153;
  uint64_t d = doy - (153 * mp + 2) / 5 + 1;
  uint64_t m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2)
    ++y;

  int hour = static_cast<int>(remSecs / 3600);
  int minute = static_cast<int>((remSecs % 3600) / 60);
  int second = static_cast<int>(remSecs % 60);

  std::ostringstream oss;
  oss << std::setw(4) << std::setfill('0') << y << '-' << std::setw(2) << m
      << '-' << std::setw(2) << d << 'T' << std::setw(2) << hour << ':'
      << std::setw(2) << minute << ':' << std::setw(2) << second << '.'
      << std::setw(3) << remMs << 'Z';
  return oss.str();
}

inline std::string filetimeToIsoUtc(uint64_t ft) {
  if (ft == 0)
    return "Unknown";
  int64_t ms = static_cast<int64_t>(ft / 10000ULL) - 11644473600000LL;
  return unixMsToIsoUtc(ms);
}

inline std::string decodeDosDateTime(uint16_t dosDate, uint16_t dosTime) {
  if (dosDate == 0 && dosTime == 0)
    return "";
  int year = ((dosDate >> 9) & 0x7F) + 1980;
  int month = (dosDate >> 5) & 0x0F;
  int day = dosDate & 0x1F;
  int hour = (dosTime >> 11) & 0x1F;
  int minute = (dosTime >> 5) & 0x3F;
  int second = (dosTime & 0x1F) * 2;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 ||
      minute > 59 || second > 59)
    return "";
  std::ostringstream oss;
  oss << std::setw(4) << std::setfill('0') << year << '-' << std::setw(2)
      << month << '-' << std::setw(2) << day << 'T' << std::setw(2) << hour
      << ':' << std::setw(2) << minute << ':' << std::setw(2) << second;
  return oss.str();
}

inline std::string formatMftReference(uint64_t raw) {
  if (raw == 0)
    return "";
  uint64_t entry = raw & 0x0000FFFFFFFFFFFFULL;
  uint16_t seq = static_cast<uint16_t>((raw >> 48) & 0xFFFFU);
  std::ostringstream oss;
  oss << "Entry #" << entry << " (seq " << seq << ")";
  return oss.str();
}

// UTF-8 <-> UTF-16LE helpers
inline void appendUtf8(std::string &out, uint32_t cp) {
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0x10FFFF) {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out += "\xEF\xBF\xBD";
  }
}

inline std::string utf16LeToUtf8(const uint8_t *data, size_t byteLen) {
  std::string out;
  out.reserve(byteLen / 2);
  size_t i = 0;
  while (i + 1 < byteLen) {
    uint16_t u1 =
        static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
    i += 2;
    if (u1 >= 0xD800 && u1 <= 0xDBFF && i + 1 < byteLen) {
      uint16_t u2 = static_cast<uint16_t>(data[i]) |
                    (static_cast<uint16_t>(data[i + 1]) << 8);
      if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
        i += 2;
        uint32_t cp =
            0x10000U + ((uint32_t(u1 - 0xD800) << 10) | uint32_t(u2 - 0xDC00));
        appendUtf8(out, cp);
        continue;
      }
    }
    appendUtf8(out, u1);
  }
  return out;
}

inline std::vector<uint16_t> utf8ToUtf16(std::string_view s) {
  std::vector<uint16_t> out;
  out.reserve(s.size());
  size_t i = 0;
  while (i < s.size()) {
    uint8_t c = static_cast<uint8_t>(s[i]);
    uint32_t cp = 0xFFFD;
    if (c < 0x80) {
      cp = c;
      i += 1;
    } else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
      cp = ((c & 0x1F) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3F);
      i += 2;
    } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
      cp = ((c & 0x0F) << 12) |
           ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
           (static_cast<uint8_t>(s[i + 2]) & 0x3F);
      i += 3;
    } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
      cp = ((c & 0x07) << 18) |
           ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
           ((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
           (static_cast<uint8_t>(s[i + 3]) & 0x3F);
      i += 4;
    } else {
      i += 1;
    }
    if (cp <= 0xFFFF) {
      out.push_back(static_cast<uint16_t>(cp));
    } else if (cp <= 0x10FFFF) {
      cp -= 0x10000;
      out.push_back(static_cast<uint16_t>(0xD800 + (cp >> 10)));
      out.push_back(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
    }
  }
  return out;
}

inline std::string decodeLegacyBytes(const uint8_t *data, size_t len,
                                     int codePage) {
  if (len == 0)
    return {};
  if (codePage == 65001) {
    return std::string(reinterpret_cast<const char *>(data), len);
  }
  // Windows-1252 0x80..0x9F Unicode mapping table
  static constexpr uint16_t kCp1252[32] = {
      0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
      0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
      0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
      0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178};
  // Windows-1251 0x80..0xFF partial common Cyrillic range
  std::string out;
  out.reserve(len);
  for (size_t i = 0; i < len; ++i) {
    uint8_t b = data[i];
    if (b < 0x80) {
      out.push_back(static_cast<char>(b));
    } else if (codePage == 28591) {
      appendUtf8(out, b);
    } else if (codePage == 1251) {
      if (b >= 0xC0)
        appendUtf8(out, 0x0410U + (b - 0xC0));
      else if (b == 0xA8)
        appendUtf8(out, 0x0401);
      else if (b == 0xB8)
        appendUtf8(out, 0x0451);
      else
        appendUtf8(out, b);
    } else {
      // Default CP1252
      if (b >= 0x80 && b <= 0x9F)
        appendUtf8(out, kCp1252[b - 0x80]);
      else
        appendUtf8(out, b);
    }
  }
  return out;
}

struct Guid {
  uint32_t d1 = 0;
  uint16_t d2 = 0;
  uint16_t d3 = 0;
  std::array<uint8_t, 8> d4 = {};

  std::string toString() const {
    std::ostringstream oss;
    oss << '{' << std::hex << std::nouppercase << std::setfill('0')
        << std::setw(8) << d1 << '-' << std::setw(4) << d2 << '-'
        << std::setw(4) << d3 << '-' << std::setw(2) << int(d4[0])
        << std::setw(2) << int(d4[1]) << '-' << std::setw(2) << int(d4[2])
        << std::setw(2) << int(d4[3]) << std::setw(2) << int(d4[4])
        << std::setw(2) << int(d4[5]) << std::setw(2) << int(d4[6])
        << std::setw(2) << int(d4[7]) << '}';
    return oss.str();
  }

  std::string bareLower() const {
    auto s = toString();
    return s.substr(1, s.size() - 2);
  }
};

inline UuidV1Info decodeUuidV1(const Guid &g) {
  UuidV1Info info;
  const uint8_t version = static_cast<uint8_t>((g.d3 >> 12) & 0x0F);
  const bool rfc4122 = (g.d4[0] & 0xC0) == 0x80;
  if (version != 1 || !rfc4122)
    return info;
  info.isV1 = true;
  info.clockSequence =
      static_cast<uint16_t>(((g.d4[0] & 0x3F) << 8) | g.d4[1]);
  info.macAddress = hexBytes(g.d4.data() + 2, 6, ":");
  info.multicastOrLocal = ((g.d4[2] & 0x01) != 0) || ((g.d4[2] & 0x02) != 0);

  const uint64_t ts100ns =
      (static_cast<uint64_t>(g.d3 & 0x0FFF) << 48) |
      (static_cast<uint64_t>(g.d2) << 32) | static_cast<uint64_t>(g.d1);
  // 100ns intervals from 1582-10-15T00:00:00Z to 1970-01-01T00:00:00Z =
  // 122192928000000000ULL (12219292800000 ms)
  int64_t unixMs =
      static_cast<int64_t>(ts100ns / 10000ULL) - 12219292800000LL;
  info.timestampUtc = unixMsToIsoUtc(unixMs);
  return info;
}

inline std::string folderName(const Guid &id) {
  static const std::unordered_map<std::string, std::string> kNames = {
      {"20d04fe0-3aea-1069-a2d8-08002b30309d", "My Computer"},
      {"450d8fba-ad25-11d0-98a8-0800361b1103", "My Documents"},
      {"645ff040-5081-101b-9f08-00aa002f954e", "Recycle Bin"},
      {"ff393560-c2a7-11cf-bff4-444553540000", "History"},
      {"208d2c60-3aea-1069-a2d7-08002b30309d", "Network"},
      {"d20ea4e1-3957-11d2-a40b-0c5020524153", "Administrative Tools"},
      {"7bd29e00-76c1-11cf-9dd0-00a0c9034933", "Fonts"},
      {"fd228cb7-ae11-4ae3-864c-16f3910ab8fe", "Libraries"},
      {"b4bfcc3a-db2c-424c-b029-7fe99a87c641", "Desktop"},
      {"f02c1a0d-be21-4350-88b0-7367fc96ef3c", "Network Connections"},
      {"374de290-123f-4565-9164-39c4925e467b", "Downloads"},
      {"b7bede81-df94-4682-a7d8-57a52620b86f", "Programs and Features"},
      {"d34df89c-7d98-4355-9ad1-5eb0927e5c4a", "Public"},
      {"1f4de370-d627-11d1-ba4f-00a0c91eedba", "Pictures"},
      {"fdd39ad0-238f-46af-adb4-6c85480369c7", "Documents"},
      {"3d1d4be3-4556-4f02-935a-24a9c1104a48", "Music"},
      {"7d1d3a04-debb-4115-95cf-2f29da2920da", "Videos"},
      {"0762d272-c50a-4bb0-a382-697dcd729b80", "Control Panel"},
      {"724ef170-a42d-4fef-9f26-b60e846fba4f", "Start Menu"},
      {"4c5c32ff-bfc0-4b15-8523-4a64f5a117f8", "Quick Access"},
      {"b97d20bb-f46a-4c97-ba10-5e3608430854", "Device Manager"},
      {"8e74d236-7f35-4720-b138-1fed0b85ea75", "Sync Center"},
      {"0ac0837c-bbf8-452a-850d-79d08e667ca7", "This PC"},
      {"31c0dd25-9439-4f12-bf41-7ff4eda38722", "Recent Items"},
      {"5fa96407-7e77-483c-ac93-691d05850de8", "Bluetooth Devices"},
      {"21ec2020-3aea-1069-a2dd-08002b30309d", "Control Panel"},
      {"59031a47-3f72-44a7-89c5-5595fe6b30ee", "Users"},
      {"93412589-74d4-4e4e-ad0e-e0cb621440fd", "OneDrive"},
      {"98ec0e18-2098-4d44-8644-66979315a281", "Saved Pictures"},
      {"b7534046-3ec3-4d57-a5df-3bd9c70b8c09", "Applications"},
      {"1cf1260c-4dd0-4ebb-811f-33c57269944c", "Music"},
      {"ae50c081-ebd2-438a-8655-8a092e34987a", "Videos"},
      {"f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a", "Public Videos"},
      {"6d809377-6af0-444b-8957-a3773f02200e", "Program Files"},
      {"7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e", "Program Files (x86)"},
      {"f38bf404-1d43-42f2-9305-67de0b28fc23", "Windows"},
      {"1ac14e77-02e7-4e5d-b744-2eb1ae5198b7", "System32"},
      {"8983036c-27c0-404b-8f08-102d10dcfd74", "Roaming"},
      {"4badfc52-5034-46e4-a2ba-21cc987be871", "Startup"},
      {"df7266ac-9274-4867-8d55-3bd661de872d", "Games"},
      {"de61d971-5ebc-4f02-a3a9-6c82895e5c04", "Storage Devices"},
      {"1777f761-68ad-4d8a-87bd-30b759fa33dd", "Favorites"},
      {"bfb9d5e0-c6a9-404c-b2b2-ae6db6af4968", "Programs"},
      {"dfdf76a2-c82a-4d63-906a-5644ac457385", "Public Documents"},
      {"de92c1c7-837f-4f69-a3bb-86e631204a23", "Recorded TV"},
      {"18989b1d-99b5-455b-841c-ab7c74e4ddfc", "Saved Games"},
      {"0db7e03f-fc29-4dc6-9020-ff41b59e513a", "Recorded TV"},
      {"b2c5e279-7add-439f-b28c-c41fe1bbf672", "Camera Roll"}};
  auto it = kNames.find(id.bareLower());
  return it != kNames.end() ? it->second : id.toString();
}

inline std::string csidlName(uint32_t id) {
  switch (id) {
  case 0x00: return "CSIDL_DESKTOP";
  case 0x02: return "CSIDL_PROGRAMS";
  case 0x05: return "CSIDL_PERSONAL";
  case 0x06: return "CSIDL_FAVORITES";
  case 0x07: return "CSIDL_STARTUP";
  case 0x08: return "CSIDL_RECENT";
  case 0x09: return "CSIDL_SENDTO";
  case 0x0b: return "CSIDL_STARTMENU";
  case 0x10: return "CSIDL_DESKTOPDIRECTORY";
  case 0x11: return "CSIDL_DRIVES";
  case 0x14: return "CSIDL_FONTS";
  case 0x16: return "CSIDL_COMMON_STARTMENU";
  case 0x17: return "CSIDL_COMMON_PROGRAMS";
  case 0x18: return "CSIDL_COMMON_STARTUP";
  case 0x19: return "CSIDL_COMMON_DESKTOPDIRECTORY";
  case 0x1a: return "CSIDL_APPDATA";
  case 0x1c: return "CSIDL_LOCAL_APPDATA";
  case 0x23: return "CSIDL_COMMON_APPDATA";
  case 0x24: return "CSIDL_WINDOWS";
  case 0x25: return "CSIDL_SYSTEM";
  case 0x26: return "CSIDL_PROGRAM_FILES";
  case 0x27: return "CSIDL_MYPICTURES";
  case 0x28: return "CSIDL_PROFILE";
  case 0x29: return "CSIDL_SYSTEMX86";
  case 0x2a: return "CSIDL_PROGRAM_FILESX86";
  case 0x2b: return "CSIDL_PROGRAM_FILES_COMMON";
  case 0x2e: return "CSIDL_COMMON_DOCUMENTS";
  default: return hex32(id);
  }
}

inline std::string networkProviderName(uint32_t id) {
  switch (id) {
  case 0x00020000: return "WNNC_NET_LANMAN (SMB/CIFS)";
  case 0x00030000: return "WNNC_NET_NETWARE";
  case 0x00040000: return "WNNC_NET_VINES";
  case 0x001a0000: return "WNNC_NET_AVID";
  case 0x002e0000: return "WNNC_NET_DAV (WebDAV)";
  case 0x002f0000: return "WNNC_NET_RDR2SAMPLE";
  case 0x003b0000: return "WNNC_NET_9P (WSL)";
  default: return hex32(id);
  }
}

inline std::string detectOverlayMagic(const uint8_t *data, size_t len) {
  if (len == 0)
    return "";
  if (len >= 2 && data[0] == 'M' && data[1] == 'Z')
    return "PE Executable (MZ)";
  if (len >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 &&
      data[3] == 0x04)
    return "ZIP / Office Archive (PK)";
  if (len >= 6 && data[0] == 0x37 && data[1] == 0x7A && data[2] == 0xBC &&
      data[3] == 0xAF && data[4] == 0x27 && data[5] == 0x1C)
    return "7-Zip Archive";
  if (len >= 4 && data[0] == 'R' && data[1] == 'a' && data[2] == 'r' &&
      data[3] == '!')
    return "RAR Archive";
  if (len >= 4 && data[0] == '%' && data[1] == 'P' && data[2] == 'D' &&
      data[3] == 'F')
    return "PDF Document";
  if (len >= 4 && data[0] == 'M' && data[1] == 'S' && data[2] == 'C' &&
      data[3] == 'F')
    return "Microsoft Cabinet (CAB)";
  if (len >= 8 && data[0] == 0xD0 && data[1] == 0xCF && data[2] == 0x11 &&
      data[3] == 0xE0)
    return "OLE2 / MSI Compound Binary";
  if (len >= 20 && std::memcmp(data, kSignature.data(), 20) == 0)
    return "Nested Shell Link (LNK)";
  if (len >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' &&
      data[3] == 'F')
    return "ELF Binary";
  if (len >= 2 && data[0] == 0x1F && data[1] == 0x8B)
    return "GZIP Stream";
  if (len >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' &&
      data[3] == 'G')
    return "PNG Image";
  // Check printable script / text payload
  size_t checkLen = std::min<size_t>(len, 256);
  size_t printable = 0;
  for (size_t i = 0; i < checkLen; ++i) {
    uint8_t b = data[i];
    if ((b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\r' || b == '\n')
      ++printable;
  }
  if (printable * 100 >= checkLen * 85) {
    std::string head = toLowerAscii(
        std::string_view(reinterpret_cast<const char *>(data), checkLen));
    if (head.find("<script") != std::string::npos ||
        head.find("<hta:") != std::string::npos ||
        head.find("<html") != std::string::npos)
      return "HTML / HTA Script";
    if (head.find("powershell") != std::string::npos ||
        head.find("invoke-") != std::string::npos ||
        head.find("function ") != std::string::npos)
      return "PowerShell / Script Text";
    if (head.find("@echo") != std::string::npos ||
        head.find("cmd ") != std::string::npos)
      return "Batch Script Text";
    return "ASCII / Script Text";
  }
  return "Unknown Binary";
}

inline std::string joinPath(std::string a, std::string_view b) {
  if (a.empty())
    return std::string(b);
  if (b.empty())
    return a;
  if (a.back() == '\\' && b.front() == '\\')
    a.pop_back();
  else if (a.back() != '\\' && b.front() != '\\')
    a.push_back('\\');
  a.append(b.data(), b.size());
  return a;
}

struct Block {
  const uint8_t *ptr = nullptr;
  size_t len = 0;
  int codePage = 1252;
  int64_t base = 0;

  size_t size() const { return len; }

  ByteSpan span(size_t pos = 0, int64_t count = -1) const {
    size_t n = count < 0 ? (pos <= len ? len - pos : 0)
                         : static_cast<size_t>(count);
    if (pos > len || n == 0 || n > len - pos)
      return {};
    return {base + static_cast<int64_t>(pos), static_cast<int64_t>(n)};
  }

  Block sub(size_t pos, size_t count) const {
    require(pos <= len && count <= len - pos);
    return {ptr + pos, count, codePage, base + static_cast<int64_t>(pos)};
  }

  template <class T = uint32_t> T number(size_t pos) const {
    require(pos <= len && sizeof(T) <= len - pos);
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(T); ++i)
      v |= static_cast<uint64_t>(ptr[pos + i]) << (i * 8);
    return static_cast<T>(v);
  }

  uint16_t word(size_t pos) const { return number<uint16_t>(pos); }

  Guid guid(size_t pos) const {
    require(pos <= len && 16 <= len - pos);
    Guid g;
    g.d1 = number<uint32_t>(pos);
    g.d2 = word(pos + 4);
    g.d3 = word(pos + 6);
    for (size_t i = 0; i < 8; ++i)
      g.d4[i] = ptr[pos + 8 + i];
    return g;
  }

  std::string text(bool wide) const {
    if (!wide)
      return decodeLegacyBytes(ptr, len, codePage);
    return utf16LeToUtf8(ptr, len);
  }

  std::string terminated(size_t pos, bool wide = false,
                         size_t *next = nullptr,
                         ByteSpan *outSpan = nullptr) const {
    const size_t step = wide ? 2 : 1;
    size_t end = pos;
    while (true) {
      require(end - pos < 1024 * 1024, "Excessively long shortcut string.");
      uint16_t ch = wide ? word(end) : number<uint8_t>(end);
      if (ch == 0)
        break;
      end += step;
    }
    if (next)
      *next = end + step;
    if (outSpan)
      *outSpan = span(pos, static_cast<int64_t>(end - pos + step));
    return sub(pos, end - pos).text(wide);
  }

  std::string path(size_t field, size_t unicodeField, uint32_t minimum,
                   ByteSpan *outSpan = nullptr) const {
    const uint32_t offset = unicodeField ? number<uint32_t>(unicodeField) : 0;
    const uint32_t start = offset ? offset : number<uint32_t>(field);
    require(start >= minimum);
    return terminated(start, offset != 0, nullptr, outSpan);
  }
};

inline std::string bits(uint32_t mask,
                        const std::vector<const char *> &labels) {
  std::string out = hex32(mask);
  bool first = true;
  for (size_t i = 0; i < labels.size(); ++i) {
    if (mask & (1U << i)) {
      out += first ? "  " : ", ";
      out += labels[i];
      first = false;
    }
  }
  return out;
}

inline std::string propertyName(const Guid &format, uint32_t id) {
  auto f = format.bareLower();
  if (f == "9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3") {
    switch (id) {
    case 2: return "AppUserModel.RelaunchCommand";
    case 3: return "AppUserModel.RelaunchIconResource";
    case 4: return "AppUserModel.RelaunchDisplayNameResource";
    case 5: return "AppUserModel.ID";
    case 6: return "AppUserModel.IsDestListSeparator";
    case 9: return "AppUserModel.PreventPinning";
    }
  }
  if (f == "b725f130-47ef-101a-a5f1-02608c9eebac" && id == 10)
    return "ItemNameDisplay";
  return "Property " + std::to_string(id);
}

inline std::string propertyValue(Block typed) {
  uint16_t type = typed.word(0);
  Block data = typed.sub(4, typed.size() - 4);
  switch (type) {
  case 0: return "(empty)";
  case 1: return "(null)";
  case 2: return std::to_string(data.number<int16_t>(0));
  case 3:
  case 22: return std::to_string(data.number<int32_t>(0));
  case 11: return data.word(0) ? "True" : "False";
  case 16: return std::to_string(static_cast<int>(data.number<int8_t>(0)));
  case 17: return std::to_string(static_cast<unsigned>(data.number<uint8_t>(0)));
  case 18: return std::to_string(data.word(0));
  case 19:
  case 23: return std::to_string(data.number<uint32_t>(0));
  case 20: return std::to_string(data.number<int64_t>(0));
  case 21: return std::to_string(data.number<uint64_t>(0));
  case 8:
  case 30:
  case 31: {
    size_t length = data.number<uint32_t>(0);
    if (type == 31)
      length *= 2;
    require(length <= 1024 * 1024, "Excessively long property string.");
    std::string value = data.sub(4, length).text(type != 30);
    while (!value.empty() && value.back() == '\0')
      value.pop_back();
    return value.empty() ? "(empty string)" : value;
  }
  case 0x101f: {
    uint32_t count = data.number<uint32_t>(0);
    require(count <= 4096 && data.size() <= 1024 * 1024,
            "Property list too large.");
    std::string joined;
    size_t offset = 4;
    for (uint32_t i = 0; i < count; ++i) {
      size_t bytes = static_cast<size_t>(data.number<uint32_t>(offset)) * 2;
      offset += 4;
      std::string text = data.sub(offset, bytes).text(true);
      while (!text.empty() && text.back() == '\0')
        text.pop_back();
      if (i > 0)
        joined += ", ";
      joined += text;
      offset += (bytes + 3) & ~size_t(3);
    }
    return joined.empty() ? "(empty list)" : joined;
  }
  case 64:
    return filetimeToIsoUtc(data.number<uint64_t>(0));
  case 72:
    return data.guid(0).toString();
  default: {
    size_t previewLen = std::min<size_t>(32, data.size());
    return "VT " + hex16(type) + " · " + std::to_string(data.size()) +
           " bytes · " + hexBytes(data.ptr, previewLen, " ");
  }
  }
}

inline void readProperties(Block store, Section &s) {
  size_t pos = 0;
  while (pos + 4 <= store.size()) {
    uint32_t size = store.number<uint32_t>(pos);
    if (size == 0)
      break;
    Block storage = store.sub(pos, size);
    pos += size;
    require(storage.number<uint32_t>(4) == 0x53505331,
            "Invalid property storage version.");
    Guid format = storage.guid(8);
    bool named = format.bareLower() == "d5cdd505-2e9c-101b-9397-08002b2cf9ae";
    require(s.fields.size() < 4096, "Too many stored properties.");
    s.add("Property format", format.toString(), storage.span(8, 16));
    size_t offset = 24;
    while (offset + 4 <= storage.size()) {
      uint32_t length = storage.number<uint32_t>(offset);
      if (length == 0)
        break;
      require(s.fields.size() < 4096, "Too many stored properties.");
      Block entry = storage.sub(offset, length);
      offset += length;
      uint32_t id = entry.number<uint32_t>(4);
      size_t start = 9;
      std::string name;
      if (named) {
        require(id >= 2 && id <= 65536 && id % 2 == 0,
                "Invalid property name length.");
        name = entry.sub(start, id).terminated(0, true);
        start += id;
      } else {
        name = propertyName(format, id);
      }
      s.add(name, propertyValue(entry.sub(start, entry.size() - start)),
            entry.span());
    }
  }
}

inline std::string readInfo(Block info, Section &s) {
  uint32_t h = info.number<uint32_t>(4);
  uint32_t flags = info.number<uint32_t>(8);
  require((h == 28 || h >= 36) && h <= info.size());
  ByteSpan suffixSpan;
  std::string suffix = info.path(24, h >= 36 ? 32 : 0, h, &suffixSpan);
  std::string local, share;
  if (flags & 1) {
    uint32_t offset = info.number<uint32_t>(12);
    require(offset >= h);
    Block volume = info.sub(offset, info.number<uint32_t>(offset));
    static constexpr const char *kTypes[] = {
        "Unknown", "No root directory", "Removable", "Fixed",
        "Remote",  "CD-ROM",            "RAM disk"};
    uint32_t dt = volume.number<uint32_t>(4);
    s.add("Drive type", dt < 7 ? kTypes[dt] : "Unknown", volume.span(4, 4));
    s.add("Serial number", hex32(volume.number<uint32_t>(8)),
          volume.span(8, 4));
    bool wide = volume.number<uint32_t>(12) == 20;
    ByteSpan labelSpan;
    s.add("Volume label",
          volume.path(12, wide ? 16 : 0, wide ? 20 : 16, &labelSpan), labelSpan);
    ByteSpan ansiSpan;
    s.add("Local base path (ANSI)", info.path(16, 0, h, &ansiSpan), ansiSpan);
    ByteSpan localSpan;
    local = info.path(16, h >= 36 ? 28 : 0, h, &localSpan);
    s.add("Local base path", local, localSpan);
  }
  if (flags & 2) {
    uint32_t offset = info.number<uint32_t>(20);
    require(offset >= h);
    Block net = info.sub(offset, info.number<uint32_t>(offset));
    bool wide = net.number<uint32_t>(8) > 20;
    ByteSpan shareSpan;
    share = net.path(8, wide ? 20 : 0, wide ? 28 : 20, &shareSpan);
    s.add("Network share", share, shareSpan);
    if (net.number<uint32_t>(4) & 1) {
      ByteSpan devSpan;
      s.add("Device", net.path(12, wide ? 24 : 0, wide ? 28 : 20, &devSpan),
            devSpan);
    }
    if (net.number<uint32_t>(4) & 2) {
      s.add("Network provider", networkProviderName(net.number<uint32_t>(16)),
            net.span(16, 4));
    }
  }
  if (!suffix.empty())
    s.add("Common suffix", suffix, suffixSpan);
  return joinPath(local.empty() ? share : local, suffix);
}

inline std::string readItems(Block list, Section &s) {
  require(list.size() <= 65535, "Oversized target ID list.");
  std::string volume, shortPath, longPath, localized;
  size_t pos = 0;
  while (pos + 2 <= list.size()) {
    uint16_t length = list.word(pos);
    if (length == 0)
      break;
    Block item = list.sub(pos, length);
    pos += length;
    uint8_t type = item.number<uint8_t>(2);
    switch (type & 0x70) {
    case 0x10:
      if (length >= 20)
        s.add("Root folder", folderName(item.guid(4)), item.span(4, 16));
      break;
    case 0x20:
      if (type & 1) {
        ByteSpan sp;
        volume = item.terminated(3, false, nullptr, &sp);
        if (!volume.empty())
          s.add("Volume", volume, sp);
      }
      break;
    case 0x40:
      if (length > 5) {
        ByteSpan sp;
        std::string location = item.terminated(5, false, nullptr, &sp);
        s.add("Network location", location, sp);
        if (location.rfind("\\\\", 0) == 0)
          volume = location;
      }
      break;
    case 0x30: {
      size_t end = 0;
      ByteSpan nameSpan;
      std::string name = item.terminated(14, (type & 4) != 0, &end, &nameSpan);
      std::string full = name, display;
      if (length >= 12) {
        std::string modDos = decodeDosDateTime(item.word(8), item.word(10));
        if (!modDos.empty())
          s.add("Item modified (" + name + ")", modDos, item.span(8, 4));
      }
      for (size_t p = end + (end % 2); p + 8 <= length;) {
        uint16_t size = item.word(p);
        if (size < 8 || size > length - p)
          break;
        Block ext = item.sub(p, size);
        p += size;
        uint16_t version = ext.word(2);
        uint32_t sig = ext.number<uint32_t>(4);
        if (sig != 0xbeef0004 || version < 3) {
          s.add("Item extension", hex32(sig), ext.span());
          continue;
        }
        if (size >= 16) {
          std::string cDos = decodeDosDateTime(ext.word(8), ext.word(10));
          std::string aDos = decodeDosDateTime(ext.word(12), ext.word(14));
          if (!cDos.empty())
            s.add("Extension created", cDos, ext.span(8, 4));
          if (!aDos.empty())
            s.add("Extension accessed", aDos, ext.span(12, 4));
        }
        if (version >= 7 && size >= 28) {
          std::string mft = formatMftReference(ext.number<uint64_t>(20));
          if (!mft.empty())
            s.add("MFT reference", mft, ext.span(20, 8));
        }
        size_t offset = version >= 7 ? 36 : 18;
        if (offset + 2 > size)
          continue;
        bool hasLocalized = ext.word(offset) != 0;
        offset += 2 + (version >= 8 ? 4 : 0) + (version >= 9 ? 4 : 0);
        if (offset >= size)
          continue;
        size_t extEnd = 0;
        std::string value = ext.terminated(offset, true, &extEnd);
        if (!value.empty())
          full = value;
        if (hasLocalized && extEnd < size)
          display = ext.terminated(extEnd, version >= 7);
      }
      shortPath = joinPath(shortPath, name);
      longPath = joinPath(longPath, full);
      localized = joinPath(localized, display.empty() ? full : display);
      break;
    }
    default:
      s.add("Item type", hex32(type), item.span());
      break;
    }
  }
  require(pos + 2 == list.size());
  if (!shortPath.empty())
    s.add("Short name", shortPath, list.span());
  if (!longPath.empty())
    s.add("Long name", longPath, list.span());
  if (!localized.empty() && localized != longPath)
    s.add("Localized name", localized, list.span());
  return joinPath(volume, longPath);
}

inline void readExtra(Block b, Section &s, Report &report) {
  uint32_t id = b.number<uint32_t>(4);
  s.add("Block",
        hex32(id) + "  (" + std::to_string(b.size()) + " bytes)", b.span());
  switch (id) {
  case 0xa0000001:
  case 0xa0000006:
  case 0xa0000007: {
    ByteSpan sp;
    std::string value;
    if (b.size() >= 788) {
      value = b.sub(268, 520).terminated(0, true, nullptr, &sp);
      if (value.empty())
        value = b.sub(8, 260).terminated(0, false, nullptr, &sp);
    } else if (b.size() >= 268) {
      value = b.sub(8, 260).terminated(0, false, nullptr, &sp);
    }
    if (id == 0xa0000001) {
      s.add("Environment target", value, sp);
      report.sources.envTarget = value;
      if (report.link.target.empty() || (report.flags & 0x02000000U))
        report.link.target = value;
    } else if (id == 0xa0000007) {
      s.add("Environment icon", value, sp);
      report.sources.envIcon = value;
      if (report.link.icon.empty())
        report.link.icon = value;
    } else {
      s.add("Darwin ID", value, sp);
    }
    break;
  }
  case 0xa0000002: {
    if (b.size() >= 108) {
      std::string font = b.sub(44, 64).text(true);
      auto nul = font.find('\0');
      if (nul != std::string::npos)
        font.resize(nul);
      s.add("Console font", font, b.span(44, 64));
    }
    break;
  }
  case 0xa0000003: {
    if (b.size() >= 96) {
      std::string mid = b.sub(16, 16).text(false);
      auto nul = mid.find('\0');
      if (nul != std::string::npos)
        mid.resize(nul);
      s.add("Machine ID", mid, b.span(16, 16));
      report.tracker.valid = true;
      report.tracker.machineId = mid;

      Guid g0 = b.guid(32);
      Guid g1 = b.guid(48);
      Guid g2 = b.guid(64);
      Guid g3 = b.guid(80);
      report.tracker.droidVolume = g0.toString();
      report.tracker.droidObject = g1.toString();
      report.tracker.birthVolume = g2.toString();
      report.tracker.birthObject = g3.toString();

      s.add("Droid volume", report.tracker.droidVolume, b.span(32, 16));
      s.add("Droid object", report.tracker.droidObject, b.span(48, 16));
      s.add("Birth droid volume", report.tracker.birthVolume, b.span(64, 16));
      s.add("Birth droid object", report.tracker.birthObject, b.span(80, 16));

      auto v1 = decodeUuidV1(g1);
      if (v1.isV1) {
        report.tracker.macAddress = v1.macAddress;
        report.tracker.createdUtc = v1.timestampUtc;
        report.tracker.clockSequence = v1.clockSequence;
        s.add("Tracker MAC (UUIDv1)", v1.macAddress, b.span(48, 16));
        s.add("Tracker timestamp (UTC)", v1.timestampUtc, b.span(48, 16));
        s.add("Tracker clock sequence", std::to_string(v1.clockSequence),
              b.span(48, 16));
      }
      auto bv1 = decodeUuidV1(g3);
      if (bv1.isV1) {
        report.tracker.birthMacAddress = bv1.macAddress;
        report.tracker.birthCreatedUtc = bv1.timestampUtc;
        if (bv1.macAddress != v1.macAddress)
          s.add("Birth MAC (UUIDv1)", bv1.macAddress, b.span(80, 16));
        if (bv1.timestampUtc != v1.timestampUtc)
          s.add("Birth timestamp (UTC)", bv1.timestampUtc, b.span(80, 16));
      }
    }
    break;
  }
  case 0xa0000004:
    s.add("Console code page", std::to_string(b.number<uint32_t>(8)),
          b.span(8, 4));
    break;
  case 0xa0000005:
    s.add("Special folder", csidlName(b.number<uint32_t>(8)), b.span(8, 4));
    break;
  case 0xa0000008: {
    ByteSpan sp;
    s.add("Compatibility layer", b.terminated(8, true, nullptr, &sp), sp);
    break;
  }
  case 0xa0000009:
    readProperties(b.sub(8, b.size() - 8), s);
    break;
  case 0xa000000b:
    s.add("Known folder", folderName(b.guid(8)), b.span(8, 16));
    break;
  case 0xa000000c:
    s.add("Vista ID list", readItems(b.sub(8, b.size() - 8), s),
          b.span(8, static_cast<int64_t>(b.size() - 8)));
    break;
  }
}

inline std::string baseNameLower(std::string_view path) {
  size_t pos = path.find_last_of("\\/");
  std::string_view name =
      (pos == std::string_view::npos) ? path : path.substr(pos + 1);
  return toLowerAscii(trimAscii(name));
}

inline std::string extLower(std::string_view path) {
  auto base = baseNameLower(path);
  size_t dot = base.rfind('.');
  if (dot == std::string::npos)
    return "";
  return base.substr(dot);
}

inline bool isLolbinName(const std::string &name) {
  static const std::unordered_map<std::string, bool> kLolbins = {
      {"powershell.exe", true}, {"pwsh.exe", true},       {"cmd.exe", true},
      {"mshta.exe", true},      {"wscript.exe", true},    {"cscript.exe", true},
      {"rundll32.exe", true},   {"regsvr32.exe", true},   {"certutil.exe", true},
      {"bitsadmin.exe", true},  {"msiexec.exe", true},    {"wmic.exe", true},
      {"forfiles.exe", true},   {"pcalua.exe", true},     {"installutil.exe", true},
      {"regasm.exe", true},     {"regsvcs.exe", true},    {"msxsl.exe", true},
      {"hh.exe", true},         {"conhost.exe", true},    {"cmstp.exe", true},
      {"odbcconf.exe", true},   {"mavinject.exe", true},  {"scriptrunner.exe", true},
      {"bash.exe", true},       {"wsl.exe", true},        {"curl.exe", true},
      {"ftp.exe", true},        {"schtasks.exe", true},   {"sc.exe", true},
      {"vssadmin.exe", true},   {"wbadmin.exe", true},    {"%comspec%", true}};
  return kLolbins.find(name) != kLolbins.end();
}

} // namespace detail

inline bool hasEnvVar(std::string_view path) {
  size_t i = 0;
  while (i < path.size()) {
    size_t open = path.find('%', i);
    if (open == std::string_view::npos)
      return false;
    size_t close = path.find('%', open + 1);
    if (close == std::string_view::npos)
      return false;
    if (close > open + 1) {
      bool valid = true;
      for (size_t j = open + 1; j < close; ++j) {
        unsigned char ch = static_cast<unsigned char>(path[j]);
        if (!(std::isalnum(ch) || ch == '_' || ch == '(' || ch == ')' ||
              ch == '-' || ch == ' ')) {
          valid = false;
          break;
        }
      }
      if (valid)
        return true;
    }
    i = open + 1;
  }
  return false;
}

inline std::string formatHotKey(uint16_t code) {
  if (!code)
    return "None";
  std::vector<std::string> keys;
  if (code & 0x200)
    keys.emplace_back("Ctrl");
  if (code & 0x400)
    keys.emplace_back("Alt");
  if (code & 0x100)
    keys.emplace_back("Shift");
  uint8_t key = static_cast<uint8_t>(code & 0xFF);
  if ((key >= 48 && key <= 57) || (key >= 65 && key <= 90))
    keys.emplace_back(1, static_cast<char>(key));
  else if (key >= 112 && key <= 135)
    keys.emplace_back("F" + std::to_string(key - 111));
  else if (key == 144)
    keys.emplace_back("Num Lock");
  else if (key == 145)
    keys.emplace_back("Scroll Lock");
  else
    keys.emplace_back(detail::hex32(key));
  std::string out;
  for (size_t i = 0; i < keys.size(); ++i) {
    if (i > 0)
      out += " + ";
    out += keys[i];
  }
  return out;
}

inline std::string effectiveCommand(const Shortcut &link) {
  if (link.target.empty())
    return "";
  std::string cmd = link.target.find(' ') != std::string::npos
                        ? ("\"" + link.target + "\"")
                        : link.target;
  if (!link.arguments.empty())
    cmd += " " + link.arguments;
  return cmd;
}

inline AuditReport audit(const Report &report, std::string_view fileName = {}) {
  AuditReport res;
  auto addFinding = [&](RiskLevel sev, std::string id, std::string title,
                        std::string detailStr, int pts) {
    res.findings.push_back(
        {sev, std::move(id), std::move(title), std::move(detailStr)});
    res.score = std::min(100, res.score + pts);
    if (static_cast<int>(sev) > static_cast<int>(res.level))
      res.level = sev;
  };

  const auto &link = report.link;
  const std::string targetLower = detail::toLowerAscii(link.target);
  const std::string argsLower = detail::toLowerAscii(link.arguments);
  const std::string iconLower = detail::toLowerAscii(link.icon);
  const std::string base = detail::baseNameLower(link.target);

  // 1. CVE-2025-9491 (ZDI-CAN-25373) argument whitespace/control-char padding
  if (!link.arguments.empty()) {
    size_t maxRun = 0, curRun = 0, wsCount = 0, ctrlCount = 0;
    size_t leadingWs = 0;
    bool inLeading = true;
    for (unsigned char c : link.arguments) {
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++wsCount;
        ++curRun;
        if (curRun > maxRun)
          maxRun = curRun;
        if (inLeading)
          ++leadingWs;
        if (c == '\r' || c == '\n' || c == '\t')
          ++ctrlCount;
      } else {
        curRun = 0;
        inLeading = false;
      }
    }
    if (maxRun >= 30 || leadingWs >= 25 ||
        (ctrlCount >= 3 && wsCount >= 20) ||
        (link.arguments.size() > 260 && maxRun >= 15)) {
      addFinding(
          RiskLevel::Critical, "CVE-2025-9491",
          "Argument whitespace/control-char padding (CVE-2025-9491)",
          "Arguments contain " + std::to_string(wsCount) +
              " whitespace chars (longest run: " + std::to_string(maxRun) +
              ", control chars: " + std::to_string(ctrlCount) +
              ", total length: " + std::to_string(link.arguments.size()) +
              "), hiding payloads beyond the Windows Properties dialog.",
          50);
    } else if (maxRun >= 15 || ctrlCount >= 2) {
      addFinding(RiskLevel::High, "CVE-2025-9491",
                 "Suspicious whitespace or control characters in arguments",
                 "Longest whitespace run is " + std::to_string(maxRun) +
                     " with " + std::to_string(ctrlCount) + " control chars.",
                 30);
    }
  }

  // 2. LOLBin execution
  bool isLolbin = detail::isLolbinName(base) ||
                  targetLower.find("%comspec%") != std::string::npos;
  if (isLolbin) {
    bool riskyFlag =
        argsLower.find("-enc") != std::string::npos ||
        argsLower.find("-w hidden") != std::string::npos ||
        argsLower.find("-windowstyle hidden") != std::string::npos ||
        argsLower.find("bypass") != std::string::npos ||
        argsLower.find("iex") != std::string::npos ||
        argsLower.find("invoke-expression") != std::string::npos ||
        argsLower.find("downloadstring") != std::string::npos ||
        argsLower.find("downloadfile") != std::string::npos ||
        argsLower.find("frombase64string") != std::string::npos ||
        argsLower.find("http://") != std::string::npos ||
        argsLower.find("https://") != std::string::npos ||
        argsLower.find("javascript:") != std::string::npos ||
        argsLower.find("vbscript:") != std::string::npos ||
        argsLower.find("/c ") != std::string::npos ||
        argsLower.find("/k ") != std::string::npos ||
        argsLower.find("-urlcache") != std::string::npos ||
        argsLower.find("scrobj.dll") != std::string::npos;
    addFinding(
        riskyFlag ? RiskLevel::High : RiskLevel::Medium, "LOLBIN_EXEC",
        "Living-off-the-Land binary target (" + base + ")",
        riskyFlag
            ? "Target invokes a scripting/system binary with suspicious command flags."
            : "Target points to a system interpreter/LOLBin commonly abused by shortcuts.",
        riskyFlag ? 30 : 15);
  }

  // 3. Obfuscated / Encoded arguments
  if (!link.arguments.empty()) {
    size_t caretCount =
        static_cast<size_t>(std::count(link.arguments.begin(),
                                       link.arguments.end(), '^'));
    size_t backtickCount =
        static_cast<size_t>(std::count(link.arguments.begin(),
                                       link.arguments.end(), '`'));
    bool hasEncFlag = argsLower.find("-enc") != std::string::npos ||
                      argsLower.find("-encodedcommand") != std::string::npos ||
                      argsLower.find("frombase64string") != std::string::npos;
    // Detect long Base64-like token (>= 40 chars)
    bool hasLongB64 = false;
    size_t b64Run = 0;
    for (unsigned char c : link.arguments) {
      if (std::isalnum(c) || c == '+' || c == '/' || c == '=') {
        if (++b64Run >= 44)
          hasLongB64 = true;
      } else {
        b64Run = 0;
      }
    }
    bool envSlice = link.arguments.find(":~") != std::string::npos;
    if (hasEncFlag || (hasLongB64 && isLolbin) || caretCount >= 4 ||
        backtickCount >= 4 || envSlice) {
      addFinding(RiskLevel::High, "OBFUSCATED_ARGS",
                 "Encoded or obfuscated command arguments",
                 "Arguments contain Base64/encoded command indicators or shell "
                 "obfuscation (carets=" +
                     std::to_string(caretCount) + ", backticks=" +
                     std::to_string(backtickCount) + ").",
                 25);
    }
  }

  // 4. Minimized/Hidden window with LOLBin
  if (link.show == 7 && isLolbin) {
    addFinding(RiskLevel::Medium, "HIDDEN_WINDOW",
               "Minimized window with script/LOLBin target",
               "ShowCommand is Minimized (7) while invoking " + base + ".", 15);
  }

  // 5. NTLM Icon / WorkingDir remote leak
  bool remoteIcon =
      iconLower.rfind("\\\\", 0) == 0 || iconLower.rfind("http://", 0) == 0 ||
      iconLower.rfind("https://", 0) == 0 ||
      detail::toLowerAscii(report.sources.envIcon).rfind("\\\\", 0) == 0;
  if (remoteIcon) {
    addFinding(RiskLevel::High, "NTLM_ICON_LEAK",
               "Remote UNC/HTTP icon location (NTLM credential leak)",
               "Viewing this shortcut in Explorer triggers outbound SMB/WebDAV "
               "authentication to: " +
                   (!link.icon.empty() ? link.icon : report.sources.envIcon),
               30);
  }

  // 6. Remote URL / UNC payload
  bool uncTarget = targetLower.rfind("\\\\", 0) == 0;
  bool urlInArgs = argsLower.find("http://") != std::string::npos ||
                   argsLower.find("https://") != std::string::npos ||
                   argsLower.find("ftp://") != std::string::npos;
  if (uncTarget || urlInArgs) {
    addFinding(RiskLevel::High, "REMOTE_PAYLOAD",
               uncTarget ? "Remote UNC network target"
                         : "Remote URL referenced in arguments",
               uncTarget ? "Shortcut targets remote SMB/UNC path: " + link.target
                         : "Arguments reference a remote network URL.",
               25);
  }

  // 7. Icon masquerade / Double extension
  std::string targetExt = detail::extLower(link.target);
  bool execTarget =
      isLolbin || targetExt == ".exe" || targetExt == ".bat" ||
      targetExt == ".cmd" || targetExt == ".ps1" || targetExt == ".vbs" ||
      targetExt == ".js" || targetExt == ".hta" || targetExt == ".scr" ||
      targetExt == ".msi" || targetExt == ".com" || targetExt == ".pif";
  bool masqueradeIcon =
      execTarget && !iconLower.empty() &&
      (iconLower.find("shell32.dll") != std::string::npos ||
       iconLower.find("imageres.dll") != std::string::npos ||
       iconLower.find("pdf") != std::string::npos ||
       iconLower.find("word") != std::string::npos ||
       iconLower.find("excel") != std::string::npos ||
       iconLower.find("powerpnt") != std::string::npos ||
       iconLower.find("acrobat") != std::string::npos);
  bool doubleExt = false;
  if (!fileName.empty() && execTarget) {
    std::string fn = detail::baseNameLower(fileName);
    if (fn.size() > 4 && fn.substr(fn.size() - 4) == ".lnk") {
      std::string inner = fn.substr(0, fn.size() - 4);
      std::string innerExt = detail::extLower(inner);
      if (innerExt == ".pdf" || innerExt == ".doc" || innerExt == ".docx" ||
          innerExt == ".xls" || innerExt == ".xlsx" || innerExt == ".ppt" ||
          innerExt == ".pptx" || innerExt == ".txt" || innerExt == ".jpg" ||
          innerExt == ".png" || innerExt == ".zip") {
        doubleExt = true;
      }
    }
  }
  if (masqueradeIcon || doubleExt) {
    addFinding(
        RiskLevel::High, "ICON_MASQUERADE",
        doubleExt ? "Double-extension filename masking executable target"
                  : "Executable/LOLBin target disguised with benign icon",
        doubleExt
            ? "Filename \"" + std::string(fileName) +
                  "\" mimics a document while executing " + base + "."
            : "Executable target (" + base + ") uses benign/document icon (" +
                  link.icon + ").",
        25);
  }

  // 8. Target source mismatch
  std::vector<std::pair<std::string, std::string>> targetSources;
  if (!report.sources.linkInfo.empty())
    targetSources.emplace_back("LinkInfo", report.sources.linkInfo);
  if (!report.sources.idList.empty())
    targetSources.emplace_back("IDList", report.sources.idList);
  if (!report.sources.envTarget.empty())
    targetSources.emplace_back("EnvTarget", report.sources.envTarget);
  if (targetSources.size() >= 2) {
    std::string firstBase = detail::baseNameLower(targetSources[0].second);
    for (size_t i = 1; i < targetSources.size(); ++i) {
      std::string otherBase = detail::baseNameLower(targetSources[i].second);
      if (!firstBase.empty() && !otherBase.empty() && firstBase != otherBase) {
        addFinding(RiskLevel::High, "TARGET_MISMATCH",
                   "Conflicting target paths across shortcut structures",
                   targetSources[0].first + " points to \"" +
                       targetSources[0].second + "\" whereas " +
                       targetSources[i].first + " points to \"" +
                       targetSources[i].second + "\".",
                   25);
        break;
      }
    }
  }

  // 9. Trailing overlay payload
  if (report.trailingSize > 0) {
    bool dangerousMagic =
        report.overlayMagic.find("PE Executable") != std::string::npos ||
        report.overlayMagic.find("ZIP") != std::string::npos ||
        report.overlayMagic.find("Script") != std::string::npos ||
        report.overlayMagic.find("Nested Shell Link") != std::string::npos ||
        report.overlayMagic.find("CAB") != std::string::npos ||
        report.overlayMagic.find("MSI") != std::string::npos;
    addFinding(dangerousMagic ? RiskLevel::Critical : RiskLevel::Medium,
               "TRAILING_OVERLAY",
               "Trailing overlay data appended (" +
                   std::to_string(report.trailingSize) + " bytes)",
               "Detected " + std::to_string(report.trailingSize) +
                   " bytes after terminal block at offset " +
                   std::to_string(report.trailingOffset) + " · Magic: " +
                   report.overlayMagic + ".",
               dangerousMagic ? 40 : 20);
  }

  // 10. RunAsUser (UAC elevation)
  if (link.runAsAdmin) {
    addFinding(RiskLevel::Low, "RUN_AS_ADMIN",
               "Shortcut requests administrator elevation (RunAsUser)",
               "LinkFlags bit 0x2000 (RunAsUser) is set.", 10);
  }

  // Map score to overall RiskLevel (keeping max with highest individual finding)
  RiskLevel fromScore = RiskLevel::Clean;
  if (res.score >= 70)
    fromScore = RiskLevel::Critical;
  else if (res.score >= 45)
    fromScore = RiskLevel::High;
  else if (res.score >= 20)
    fromScore = RiskLevel::Medium;
  else if (res.score > 0)
    fromScore = RiskLevel::Low;
  if (static_cast<int>(fromScore) > static_cast<int>(res.level))
    res.level = fromScore;

  return res;
}

inline Report parse(const uint8_t *data, size_t size,
                    ParseOptions options = {}) {
  using namespace detail;
  require(options.maxMiB > 0 && options.maxMiB <= 256 &&
              size <= static_cast<size_t>(options.maxMiB) * 1024ULL * 1024ULL,
          "Shortcut exceeds the selected size limit.");
  require(size >= 76 && std::memcmp(data, kSignature.data(), 20) == 0,
          "Invalid Shell Link header or class ID.");

  Block file{data, size, options.codePage, 0};
  Report report;
  report.fileSize = size;
  report.fileSha256 = sha256Hex(data, size);

  auto &link = report.link;
  uint32_t flags = file.number<uint32_t>(20);
  uint32_t attrs = file.number<uint32_t>(24);
  report.flags = flags;
  report.attributes = attrs;
  report.targetSize = file.number<uint32_t>(52);
  link.directory = (attrs & 16U) != 0;
  link.runAsAdmin = (flags & 0x00002000U) != 0;
  link.iconIndex = file.number<int32_t>(56);
  link.show = file.number<uint32_t>(60);
  link.hotKey = file.word(64);

  Section header{"Header", "header", {}, {0, 76}};
  header.add(
      "Link flags",
      bits(flags,
           {"IDList", "LinkInfo", "Name", "RelativePath", "WorkingDir",
            "Arguments", "IconLocation", "Unicode", "ForceNoLinkInfo",
            "ExpString", "SeparateProcess", "Reserved", "DarwinID",
            "RunAsUser", "ExpIcon", "NoPidlAlias", "Reserved", "ShimLayer",
            "ForceNoLinkTrack", "TargetMetadata", "DisableLinkPathTracking",
            "DisableKnownFolderTracking", "DisableKnownFolderAlias",
            "AllowLinkToLink", "UnaliasOnSave", "PreferEnvironmentPath",
            "KeepLocalIDListForUNC"}),
      {20, 4});
  header.add(
      "File attributes",
      bits(attrs, {"ReadOnly", "Hidden", "System", "Reserved", "Directory",
                   "Archive", "Device", "Normal", "Temporary", "Sparse",
                   "ReparsePoint", "Compressed", "Offline",
                   "NotContentIndexed", "Encrypted"}),
      {24, 4});
  header.add("Target size", std::to_string(report.targetSize) + " bytes",
             {52, 4});

  report.createdUtc = filetimeToIsoUtc(file.number<uint64_t>(28));
  report.accessedUtc = filetimeToIsoUtc(file.number<uint64_t>(36));
  report.modifiedUtc = filetimeToIsoUtc(file.number<uint64_t>(44));
  header.add("Created", report.createdUtc, {28, 8});
  header.add("Accessed", report.accessedUtc, {36, 8});
  header.add("Modified", report.modifiedUtc, {44, 8});
  header.add("Window",
             link.show == 3 ? "Maximized"
                            : (link.show == 7 ? "Minimized" : "Normal"),
             {60, 4});
  header.add("Hotkey", formatHotKey(link.hotKey), {64, 2});
  header.add("Icon index", std::to_string(link.iconIndex), {56, 4});
  report.sections.push_back(std::move(header));

  size_t pos = 76;
  std::string idPath;
  if (flags & 1U) {
    uint16_t length = file.word(pos);
    Section items{"Target ID list",
                  "idlist",
                  {},
                  {static_cast<int64_t>(pos), static_cast<int64_t>(2 + length)}};
    idPath = readItems(file.sub(pos + 2, length), items);
    report.sources.idList = idPath;
    pos += 2 + length;
    report.sections.push_back(std::move(items));
  }
  if (flags & 2U) {
    uint32_t infoSize = file.number<uint32_t>(pos);
    Block info = file.sub(pos, infoSize);
    Section section{"Link information", "linkinfo", {}, info.span()};
    link.target = readInfo(info, section);
    report.sources.linkInfo = link.target;
    report.sections.push_back(std::move(section));
    pos += info.size();
  }

  Section strings{"Strings", "strings", {}, {}};
  size_t strStart = pos;
  std::string relative;
  bool wide = (flags & 128U) != 0;
  struct StringField {
    uint32_t bit;
    const char *label;
    std::string *dest;
  };
  StringField strFields[5] = {
      {4U, "Description", &link.description},
      {8U, "Relative path", &relative},
      {16U, "Working directory", &link.workingDir},
      {32U, "Arguments", &link.arguments},
      {64U, "Icon location", &link.icon}};
  for (auto &sf : strFields) {
    if (flags & sf.bit) {
      size_t count = static_cast<size_t>(file.word(pos)) * (wide ? 2 : 1);
      ByteSpan sp{static_cast<int64_t>(pos), static_cast<int64_t>(2 + count)};
      *sf.dest = file.sub(pos + 2, count).text(wide);
      pos += 2 + count;
      if (!sf.dest->empty())
        strings.add(sf.label, *sf.dest, sp);
    }
  }
  if (pos > strStart)
    strings.span = {static_cast<int64_t>(strStart),
                    static_cast<int64_t>(pos - strStart)};
  report.sources.relativePath = relative;
  if (link.target.empty())
    link.target = idPath.empty() ? relative : idPath;
  if (!strings.fields.empty())
    report.sections.push_back(std::move(strings));

  Section extra{"Extra data", "extradata", {}, {}};
  size_t extraStart = pos;
  while (pos + 4 <= file.size()) {
    uint32_t blockSize = file.number<uint32_t>(pos);
    if (blockSize < 4)
      break;
    require(blockSize >= 8 && extra.fields.size() < 4096,
            "Invalid or excessive extra data.");
    readExtra(file.sub(pos, blockSize), extra, report);
    pos += blockSize;
  }
  if (pos > extraStart)
    extra.span = {static_cast<int64_t>(extraStart),
                  static_cast<int64_t>(pos - extraStart)};
  if (!extra.fields.empty())
    report.sections.push_back(std::move(extra));

  if (pos + 4 < file.size()) {
    size_t trailStart = pos + 4;
    size_t trailLen = file.size() - trailStart;
    report.trailingOffset = static_cast<int64_t>(trailStart);
    report.trailingSize = trailLen;
    report.overlayMagic = detectOverlayMagic(data + trailStart, trailLen);
    report.overlaySha256 = sha256Hex(data + trailStart, trailLen);

    Section overlay{"Trailing overlay",
                    "overlay",
                    {},
                    {report.trailingOffset, static_cast<int64_t>(trailLen)}};
    overlay.add("Overlay offset", std::to_string(report.trailingOffset),
                {report.trailingOffset, static_cast<int64_t>(trailLen)});
    overlay.add("Overlay size", std::to_string(trailLen) + " bytes",
                {report.trailingOffset, static_cast<int64_t>(trailLen)});
    overlay.add("Detected magic", report.overlayMagic,
                {report.trailingOffset,
                 static_cast<int64_t>(std::min<size_t>(trailLen, 64))});
    overlay.add("Overlay SHA-256", report.overlaySha256,
                {report.trailingOffset, static_cast<int64_t>(trailLen)});
    report.sections.push_back(std::move(overlay));
  }

  report.effectiveCmd = effectiveCommand(report.link);
  report.audit = audit(report, options.fileName);
  return report;
}

inline Report parse(const std::vector<uint8_t> &data,
                    ParseOptions options = {}) {
  return parse(data.data(), data.size(), std::move(options));
}

namespace detail {
struct Writer {
  std::vector<uint8_t> bytes;

  template <class T> void put(T value) {
    uint64_t v = static_cast<uint64_t>(value);
    for (size_t i = 0; i < sizeof(T); ++i)
      bytes.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
  }

  void patch32(size_t offset, uint32_t value) {
    for (size_t i = 0; i < 4; ++i)
      bytes[offset + i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
  }

  void appendBytes(const void *ptr, size_t n) {
    const auto *p = static_cast<const uint8_t *>(ptr);
    bytes.insert(bytes.end(), p, p + n);
  }

  void appendZeros(size_t n) { bytes.insert(bytes.end(), n, 0); }

  void wide(std::string_view text) {
    for (uint16_t u : utf8ToUtf16(text))
      put<uint16_t>(u);
  }

  void latin1(std::string_view text) {
    for (uint16_t u : utf8ToUtf16(text))
      bytes.push_back(u <= 0xFF ? static_cast<uint8_t>(u) : static_cast<uint8_t>('?'));
  }

  void path(size_t ansiField, size_t wideField, std::string_view text) {
    patch32(ansiField, static_cast<uint32_t>(bytes.size()));
    latin1(text);
    bytes.push_back(0);
    patch32(wideField, static_cast<uint32_t>(bytes.size()));
    wide(text);
    put<uint16_t>(0);
  }
};

inline std::vector<uint8_t> localItems(const std::string &target,
                                       bool directory) {
  Writer items;
  static constexpr uint8_t kRoot[] = {0x14, 0x00, 0x1f, 0x50, 0xe0, 0x4f, 0xd0,
                                      0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8,
                                      0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d};
  items.appendBytes(kRoot, sizeof(kRoot));
  items.put<uint16_t>(25);
  items.put<uint8_t>(0x2f);
  items.latin1(target.substr(0, 3));
  items.appendZeros(19);

  std::vector<std::string> parts;
  size_t pos = 3;
  while (pos < target.size()) {
    size_t next = target.find('\\', pos);
    std::string part = (next == std::string::npos) ? target.substr(pos)
                                                   : target.substr(pos, next - pos);
    if (!part.empty())
      parts.push_back(std::move(part));
    if (next == std::string::npos)
      break;
    pos = next + 1;
  }

  for (size_t i = 0; i < parts.size(); ++i) {
    const auto &name = parts[i];
    if (name == "." || name == "..")
      return {};
    auto u16 = utf8ToUtf16(name);
    bool folder = directory || (i + 1 < parts.size());
    size_t itemSize = 14 + 2 * (u16.size() + 2);
    if (items.bytes.size() + itemSize + 2 > 65535)
      return {};
    items.put<uint16_t>(static_cast<uint16_t>(itemSize));
    items.put<uint8_t>(folder ? 0x35 : 0x36);
    items.put<uint8_t>(0);
    items.put<uint32_t>(0);
    items.put<uint32_t>(0);
    items.put<uint16_t>(folder ? 0x10 : 0x80);
    for (uint16_t u : u16)
      items.put<uint16_t>(u);
    items.put<uint32_t>(0);
  }
  items.put<uint16_t>(0);
  return items.bytes;
}

inline std::vector<uint8_t> linkInfo(const std::string &target, bool network) {
  Writer info;
  info.bytes.assign(36, 0);
  info.patch32(4, 36);
  info.patch32(8, network ? 2 : 1);
  std::string suffix;
  if (network) {
    std::string rest = target.substr(2);
    size_t s1 = rest.find('\\');
    if (s1 == std::string::npos || s1 == 0)
      throw std::invalid_argument("Enter a server and share name.");
    std::string server = rest.substr(0, s1);
    size_t s2 = rest.find('\\', s1 + 1);
    std::string shareName = (s2 == std::string::npos)
                                ? rest.substr(s1 + 1)
                                : rest.substr(s1 + 1, s2 - s1 - 1);
    if (shareName.empty())
      throw std::invalid_argument("Enter a server and share name.");
    if (s2 != std::string::npos)
      suffix = rest.substr(s2 + 1);

    Writer share;
    share.bytes.assign(28, 0);
    share.path(8, 20, "\\\\" + server + "\\" + shareName);
    share.patch32(0, static_cast<uint32_t>(share.bytes.size()));
    info.patch32(20, static_cast<uint32_t>(info.bytes.size()));
    info.appendBytes(share.bytes.data(), share.bytes.size());
  } else {
    info.patch32(12, static_cast<uint32_t>(info.bytes.size()));
    for (uint32_t n : {17U, 0U, 0U, 16U})
      info.put<uint32_t>(n);
    info.bytes.push_back(0);
    info.path(16, 28, target);
  }
  info.path(24, 32, suffix);
  info.patch32(0, static_cast<uint32_t>(info.bytes.size()));
  return info.bytes;
}

inline std::vector<uint8_t> envExtraBlock(uint32_t signatureId,
                                          std::string_view value) {
  Writer blk;
  blk.put<uint32_t>(788);
  blk.put<uint32_t>(signatureId);
  // 260-byte ANSI fixed buffer
  std::vector<uint16_t> u16 = utf8ToUtf16(value);
  size_t ansiLen = std::min<size_t>(u16.size(), 259);
  for (size_t i = 0; i < ansiLen; ++i)
    blk.bytes.push_back(u16[i] <= 0xFF ? static_cast<uint8_t>(u16[i])
                                       : static_cast<uint8_t>('?'));
  blk.appendZeros(260 - ansiLen);
  // 520-byte UTF-16LE fixed buffer
  size_t wideLen = std::min<size_t>(u16.size(), 259);
  for (size_t i = 0; i < wideLen; ++i)
    blk.put<uint16_t>(u16[i]);
  blk.appendZeros((260 - wideLen) * 2);
  return blk.bytes;
}

} // namespace detail

inline std::vector<uint8_t> generate(Shortcut link) {
  using namespace detail;
  auto normalizeSlash = [](std::string &s) {
    std::replace(s.begin(), s.end(), '/', '\\');
  };
  normalizeSlash(link.target);
  normalizeSlash(link.workingDir);
  normalizeSlash(link.icon);

  const bool network = link.target.rfind("\\\\", 0) == 0;
  const bool drive = link.target.size() >= 3 &&
                     std::isalpha(static_cast<unsigned char>(link.target[0])) &&
                     link.target[1] == ':' && link.target[2] == '\\';
  const bool envTarget = !network && !drive && hasEnvVar(link.target);
  const bool envIcon = hasEnvVar(link.icon);

  if (trimAscii(link.target).empty() || link.target.size() > 32767 ||
      link.target.find('\0') != std::string::npos ||
      link.target.find('"') != std::string::npos ||
      (!network && !link.target.empty() && link.target[0] == '\\') ||
      link.target.substr(drive ? 2 : 0).find(':') != std::string::npos) {
    throw std::invalid_argument(
        "Enter an unquoted Windows drive, UNC, %ENV%, or relative path.");
  }
  if (link.show != 1 && link.show != 3 && link.show != 7)
    throw std::invalid_argument("Invalid window mode.");

  const bool absolute = network || drive;
  const auto items = drive ? localItems(link.target, link.directory)
                           : std::vector<uint8_t>{};

  uint32_t flags = 0x80U | (absolute ? 2U : 0U) | (items.empty() ? 0U : 1U);
  if (link.runAsAdmin)
    flags |= 0x00002000U;
  if (envTarget)
    flags |= 0x00000200U | 0x02000000U; // HasExpString | PreferEnvironmentPath
  if (envIcon)
    flags |= 0x00004000U; // HasExpIcon

  Writer strings;
  const std::string relField = (absolute || envTarget) ? std::string{} : link.target;
  const std::array<std::string_view, 5> strVals = {
      link.description, relField, link.workingDir, link.arguments, link.icon};
  uint32_t bit = 4U;
  for (auto field : strVals) {
    if (!field.empty()) {
      auto u16 = utf8ToUtf16(field);
      if (u16.size() > 65535 || field.find('\0') != std::string_view::npos)
        throw std::invalid_argument("Invalid or excessively long text field.");
      flags |= bit;
      strings.put<uint16_t>(static_cast<uint16_t>(u16.size()));
      for (uint16_t u : u16)
        strings.put<uint16_t>(u);
    }
    bit <<= 1;
  }

  Writer out;
  out.appendBytes(kSignature.data(), kSignature.size());
  out.put<uint32_t>(flags);
  out.put<uint32_t>(link.directory ? 0x10U : 0x80U);
  out.bytes.resize(56, 0);
  out.put<int32_t>(link.iconIndex);
  out.put<uint32_t>(link.show);
  out.put<uint16_t>(link.hotKey);
  out.bytes.resize(76, 0);

  if (!items.empty()) {
    out.put<uint16_t>(static_cast<uint16_t>(items.size()));
    out.appendBytes(items.data(), items.size());
  }
  if (absolute) {
    auto info = linkInfo(link.target, network);
    out.appendBytes(info.data(), info.size());
  }
  out.appendBytes(strings.bytes.data(), strings.bytes.size());

  if (envTarget) {
    auto eb = envExtraBlock(0xa0000001U, link.target);
    out.appendBytes(eb.data(), eb.size());
  }
  if (envIcon) {
    auto ib = envExtraBlock(0xa0000007U, link.icon);
    out.appendBytes(ib.data(), ib.size());
  }
  out.put<uint32_t>(0); // terminal block
  return out.bytes;
}

// --- JSON Serialization & Lightweight Shortcut JSON Parser ---

inline std::string jsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
    case '"': out += "\\\""; break;
    case '\\': out += "\\\\"; break;
    case '\b': out += "\\b"; break;
    case '\f': out += "\\f"; break;
    case '\n': out += "\\n"; break;
    case '\r': out += "\\r"; break;
    case '\t': out += "\\t"; break;
    default:
      if (c < 0x20) {
        static constexpr char kHex[] = "0123456789abcdef";
        out += "\\u00";
        out.push_back(kHex[(c >> 4) & 0xF]);
        out.push_back(kHex[c & 0xF]);
      } else {
        out.push_back(static_cast<char>(c));
      }
      break;
    }
  }
  out.push_back('"');
  return out;
}

inline std::string spanToJson(const ByteSpan &sp) {
  if (!sp.valid())
    return "null";
  return "{\"offset\":" + std::to_string(sp.offset) +
         ",\"length\":" + std::to_string(sp.length) + "}";
}

inline std::string reportToJson(const Report &r) {
  std::ostringstream o;
  o << "{";
  o << "\"link\":{"
    << "\"target\":" << jsonEscape(r.link.target) << ","
    << "\"description\":" << jsonEscape(r.link.description) << ","
    << "\"workingDir\":" << jsonEscape(r.link.workingDir) << ","
    << "\"arguments\":" << jsonEscape(r.link.arguments) << ","
    << "\"icon\":" << jsonEscape(r.link.icon) << ","
    << "\"iconIndex\":" << r.link.iconIndex << ","
    << "\"show\":" << r.link.show << ","
    << "\"hotKey\":" << r.link.hotKey << ","
    << "\"hotKeyText\":" << jsonEscape(formatHotKey(r.link.hotKey)) << ","
    << "\"directory\":" << (r.link.directory ? "true" : "false") << ","
    << "\"runAsAdmin\":" << (r.link.runAsAdmin ? "true" : "false") << "},";
  o << "\"effectiveCommand\":" << jsonEscape(r.effectiveCmd) << ",";
  o << "\"flags\":" << r.flags << ",";
  o << "\"attributes\":" << r.attributes << ",";
  o << "\"targetSize\":" << r.targetSize << ",";
  o << "\"createdUtc\":" << jsonEscape(r.createdUtc) << ",";
  o << "\"accessedUtc\":" << jsonEscape(r.accessedUtc) << ",";
  o << "\"modifiedUtc\":" << jsonEscape(r.modifiedUtc) << ",";
  o << "\"fileSha256\":" << jsonEscape(r.fileSha256) << ",";
  o << "\"fileSize\":" << r.fileSize << ",";
  o << "\"trailingOffset\":" << r.trailingOffset << ",";
  o << "\"trailingSize\":" << r.trailingSize << ",";
  o << "\"overlayMagic\":" << jsonEscape(r.overlayMagic) << ",";
  o << "\"overlaySha256\":" << jsonEscape(r.overlaySha256) << ",";
  o << "\"sources\":{"
    << "\"linkInfo\":" << jsonEscape(r.sources.linkInfo) << ","
    << "\"idList\":" << jsonEscape(r.sources.idList) << ","
    << "\"relativePath\":" << jsonEscape(r.sources.relativePath) << ","
    << "\"envTarget\":" << jsonEscape(r.sources.envTarget) << ","
    << "\"envIcon\":" << jsonEscape(r.sources.envIcon) << "},";
  o << "\"tracker\":{"
    << "\"valid\":" << (r.tracker.valid ? "true" : "false") << ","
    << "\"machineId\":" << jsonEscape(r.tracker.machineId) << ","
    << "\"droidVolume\":" << jsonEscape(r.tracker.droidVolume) << ","
    << "\"droidObject\":" << jsonEscape(r.tracker.droidObject) << ","
    << "\"birthVolume\":" << jsonEscape(r.tracker.birthVolume) << ","
    << "\"birthObject\":" << jsonEscape(r.tracker.birthObject) << ","
    << "\"macAddress\":" << jsonEscape(r.tracker.macAddress) << ","
    << "\"birthMacAddress\":" << jsonEscape(r.tracker.birthMacAddress) << ","
    << "\"createdUtc\":" << jsonEscape(r.tracker.createdUtc) << ","
    << "\"birthCreatedUtc\":" << jsonEscape(r.tracker.birthCreatedUtc) << ","
    << "\"clockSequence\":" << r.tracker.clockSequence << "},";
  o << "\"audit\":{"
    << "\"level\":" << static_cast<int>(r.audit.level) << ","
    << "\"levelName\":" << jsonEscape(riskLevelName(r.audit.level)) << ","
    << "\"score\":" << r.audit.score << ","
    << "\"findings\":[";
  for (size_t i = 0; i < r.audit.findings.size(); ++i) {
    if (i > 0)
      o << ",";
    const auto &f = r.audit.findings[i];
    o << "{\"severity\":" << static_cast<int>(f.severity)
      << ",\"severityName\":" << jsonEscape(riskLevelName(f.severity))
      << ",\"ruleId\":" << jsonEscape(f.ruleId)
      << ",\"title\":" << jsonEscape(f.title)
      << ",\"detail\":" << jsonEscape(f.detail) << "}";
  }
  o << "]},";
  o << "\"sections\":[";
  for (size_t i = 0; i < r.sections.size(); ++i) {
    if (i > 0)
      o << ",";
    const auto &sec = r.sections[i];
    o << "{\"title\":" << jsonEscape(sec.title)
      << ",\"category\":" << jsonEscape(sec.category)
      << ",\"span\":" << spanToJson(sec.span) << ",\"fields\":[";
    for (size_t j = 0; j < sec.fields.size(); ++j) {
      if (j > 0)
        o << ",";
      const auto &fld = sec.fields[j];
      o << "{\"name\":" << jsonEscape(fld.name)
        << ",\"value\":" << jsonEscape(fld.value)
        << ",\"span\":" << spanToJson(fld.span) << "}";
    }
    o << "]}";
  }
  o << "]}";
  return o.str();
}

inline Shortcut shortcutFromJson(std::string_view json) {
  Shortcut s;
  size_t pos = 0;
  auto skipWs = [&]() {
    while (pos < json.size() &&
           std::isspace(static_cast<unsigned char>(json[pos])))
      ++pos;
  };
  auto parseString = [&]() -> std::string {
    detail::require(pos < json.size() && json[pos] == '"',
                    "Invalid JSON string.");
    ++pos;
    std::string out;
    while (pos < json.size()) {
      char c = json[pos++];
      if (c == '"')
        return out;
      if (c == '\\') {
        detail::require(pos < json.size(), "Unterminated JSON escape.");
        char esc = json[pos++];
        switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          detail::require(pos + 4 <= json.size(), "Invalid \\u escape.");
          uint32_t cp = 0;
          for (int k = 0; k < 4; ++k) {
            char h = json[pos++];
            cp <<= 4;
            if (h >= '0' && h <= '9') cp |= uint32_t(h - '0');
            else if (h >= 'a' && h <= 'f') cp |= uint32_t(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') cp |= uint32_t(h - 'A' + 10);
            else throw std::invalid_argument("Invalid hex in \\u escape.");
          }
          detail::appendUtf8(out, cp);
          break;
        }
        default: out.push_back(esc); break;
        }
      } else {
        out.push_back(c);
      }
    }
    throw std::invalid_argument("Unterminated JSON string.");
  };
  auto parseInt = [&]() -> int64_t {
    skipWs();
    size_t start = pos;
    if (pos < json.size() && (json[pos] == '-' || json[pos] == '+'))
      ++pos;
    while (pos < json.size() &&
           std::isdigit(static_cast<unsigned char>(json[pos])))
      ++pos;
    detail::require(pos > start, "Invalid JSON number.");
    return std::stoll(std::string(json.substr(start, pos - start)));
  };
  auto parseBool = [&]() -> bool {
    skipWs();
    if (json.substr(pos, 4) == "true") {
      pos += 4;
      return true;
    }
    if (json.substr(pos, 5) == "false") {
      pos += 5;
      return false;
    }
    throw std::invalid_argument("Invalid JSON boolean.");
  };
  auto skipValue = [&](auto &self) -> void {
    skipWs();
    detail::require(pos < json.size(), "Unexpected end of JSON.");
    char c = json[pos];
    if (c == '"') {
      (void)parseString();
    } else if (c == '{') {
      ++pos;
      skipWs();
      if (pos < json.size() && json[pos] == '}') { ++pos; return; }
      while (pos < json.size()) {
        skipWs();
        (void)parseString();
        skipWs();
        detail::require(pos < json.size() && json[pos] == ':', "Expected ':'.");
        ++pos;
        self(self);
        skipWs();
        if (pos < json.size() && json[pos] == ',') { ++pos; continue; }
        if (pos < json.size() && json[pos] == '}') { ++pos; return; }
        throw std::invalid_argument("Malformed JSON object.");
      }
    } else if (c == '[') {
      ++pos;
      skipWs();
      if (pos < json.size() && json[pos] == ']') { ++pos; return; }
      while (pos < json.size()) {
        self(self);
        skipWs();
        if (pos < json.size() && json[pos] == ',') { ++pos; continue; }
        if (pos < json.size() && json[pos] == ']') { ++pos; return; }
        throw std::invalid_argument("Malformed JSON array.");
      }
    } else {
      while (pos < json.size() && json[pos] != ',' && json[pos] != '}' &&
             json[pos] != ']' &&
             !std::isspace(static_cast<unsigned char>(json[pos])))
        ++pos;
    }
  };

  skipWs();
  detail::require(pos < json.size() && json[pos] == '{',
                  "Expected JSON object.");
  ++pos;
  skipWs();
  while (pos < json.size() && json[pos] != '}') {
    skipWs();
    std::string key = parseString();
    skipWs();
    detail::require(pos < json.size() && json[pos] == ':', "Expected ':'.");
    ++pos;
    skipWs();
    if (key == "target") s.target = parseString();
    else if (key == "description") s.description = parseString();
    else if (key == "workingDir") s.workingDir = parseString();
    else if (key == "arguments") s.arguments = parseString();
    else if (key == "icon") s.icon = parseString();
    else if (key == "iconIndex") s.iconIndex = static_cast<int32_t>(parseInt());
    else if (key == "show") s.show = static_cast<uint32_t>(parseInt());
    else if (key == "hotKey") s.hotKey = static_cast<uint16_t>(parseInt());
    else if (key == "directory") s.directory = parseBool();
    else if (key == "runAsAdmin") s.runAsAdmin = parseBool();
    else skipValue(skipValue);
    skipWs();
    if (pos < json.size() && json[pos] == ',') {
      ++pos;
      skipWs();
    }
  }
  detail::require(pos < json.size() && json[pos] == '}',
                  "Unterminated JSON object.");
  return s;
}

} // namespace lnk_core
