#include "block.h"
#include <algorithm>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#else
#include <iconv.h>
#endif

namespace lnk::detail {
QString decodeLegacy(QByteArrayView bytes, int codePage) {
  if (bytes.isEmpty())
    return {};
  if (codePage == 65001)
    return QString::fromUtf8(bytes);
  if (codePage == 28591)
    return QString::fromLatin1(bytes);
#ifdef Q_OS_WIN
  QString out(bytes.size(), Qt::Uninitialized);
  int count = MultiByteToWideChar(codePage, 0, bytes.data(), int(bytes.size()),
                                  reinterpret_cast<wchar_t *>(out.data()),
                                  int(out.size()));
  require(count > 0, "Cannot decode this Windows code page.");
  out.truncate(count);
  return out;
#else
  auto name = "CP" + QByteArray::number(codePage);
  QByteArray utf8(bytes.size() * 4, Qt::Uninitialized);
  auto decoder = iconv_open("UTF-8", name.constData());
  require(decoder != (iconv_t)-1, "This code page is unavailable.");
  auto input = const_cast<char *>(bytes.data());
  char *output = utf8.data();
  size_t remaining = bytes.size(), available = utf8.size();
  while (remaining) {
    if (iconv(decoder, &input, &remaining, &output, &available) != size_t(-1))
      break;
    if (available < 3 || !remaining)
      break;
    // Preserve the rest of the field after an invalid byte.
    *output++ = char(0xef);
    *output++ = char(0xbf);
    *output++ = char(0xbd);
    available -= 3;
    ++input;
    --remaining;
  }
  iconv_close(decoder);
  return QString::fromUtf8(utf8.constData(), utf8.size() - available);
#endif
}
} // namespace lnk::detail

namespace lnk {
namespace {

bool isControlChar(ushort u) {
  return (u < 0x20 && u != '\t' && u != '\r' && u != '\n') ||
         (u >= 0x7F && u <= 0x9F);
}

bool isLatinAccentedLetter(ushort u) {
  return (u >= 0x00C0 && u <= 0x00FF && u != 0x00D7 && u != 0x00F7) ||
         u == 0x0152 || u == 0x0153 || u == 0x0160 || u == 0x0161 ||
         u == 0x0178 || u == 0x017D || u == 0x017E || u == 0x0192;
}

bool isCyrillicLetter(ushort u) {
  return (u >= 0x0410 && u <= 0x044F) || u == 0x0401 || u == 0x0451 ||
         (u >= 0x0400 && u <= 0x045F);
}

bool isCjkIdeograph(ushort u) {
  return (u >= 0x4E00 && u <= 0x9FFF) || (u >= 0x3400 && u <= 0x4DBF);
}

bool isKana(ushort u) {
  return (u >= 0x3040 && u <= 0x309F) || (u >= 0x30A0 && u <= 0x30FF);
}

bool isHangul(ushort u) {
  return (u >= 0xAC00 && u <= 0xD7AF) || (u >= 0x3130 && u <= 0x318F);
}

int scoreDecodedText(const QString &decoded, int codePage) {
  int score = 0;
  int replacements = 0;
  int nonAscii = 0;
  int latinAccentedRun = 0;
  int maxLatinAccentedRun = 0;
  int cyrillicCount = 0;
  int cjkCount = 0;
  int kanaCount = 0;
  int hangulCount = 0;

  for (qsizetype i = 0; i < decoded.size(); ++i) {
    const ushort u = decoded[i].unicode();
    if (u == 0xFFFD) {
      ++replacements;
      score -= 45;
      latinAccentedRun = 0;
      continue;
    }
    if (isControlChar(u)) {
      score -= 30;
      latinAccentedRun = 0;
      continue;
    }
    if (u < 0x80) {
      latinAccentedRun = 0;
      continue;
    }

    ++nonAscii;
    if (isKana(u)) {
      ++kanaCount;
      latinAccentedRun = 0;
      score += (codePage == 932 || codePage == 65001) ? 14 : 6;
    } else if (isHangul(u)) {
      ++hangulCount;
      latinAccentedRun = 0;
      score += (codePage == 949 || codePage == 65001) ? 14 : 5;
    } else if (isCjkIdeograph(u)) {
      ++cjkCount;
      latinAccentedRun = 0;
      if (codePage == 936 || codePage == 950 || codePage == 65001)
        score += 11;
      else if (codePage == 932)
        score += 9;
      else
        score += 6;
    } else if (isCyrillicLetter(u)) {
      ++cyrillicCount;
      latinAccentedRun = 0;
      score += 10;
      // Penalize mixing Cyrillic directly adjacent to ASCII Latin letters.
      const bool prevAsciiAlpha =
          i > 0 && decoded[i - 1].unicode() < 0x80 && decoded[i - 1].isLetter();
      const bool nextAsciiAlpha = i + 1 < decoded.size() &&
                                  decoded[i + 1].unicode() < 0x80 &&
                                  decoded[i + 1].isLetter();
      if (prevAsciiAlpha || nextAsciiAlpha)
        score -= 8;
    } else if (isLatinAccentedLetter(u)) {
      ++latinAccentedRun;
      if (latinAccentedRun > maxLatinAccentedRun)
        maxLatinAccentedRun = latinAccentedRun;
      score += (latinAccentedRun <= 2) ? 6 : -4;
    } else if ((u >= 0x3000 && u <= 0x303F) || (u >= 0xFF01 && u <= 0xFF60)) {
      // CJK / fullwidth punctuation
      latinAccentedRun = 0;
      score += 5;
    } else if (u >= 0xFF61 && u <= 0xFF9F) {
      // Halfwidth katakana (frequent false positive on GBK/Big5 decoded as SJIS)
      latinAccentedRun = 0;
      score += 1;
    } else if (u >= 0x00A0 && u <= 0x00BF) {
      // Latin-1 symbols (often mojibake in CP1252)
      latinAccentedRun = 0;
      score -= 1;
    } else if (u >= 0xE000 && u <= 0xF8FF) {
      // Private use area
      latinAccentedRun = 0;
      score -= 10;
    } else {
      latinAccentedRun = 0;
      score += 1;
    }
  }

  // Strict valid multi-byte UTF-8 is highly diagnostic.
  if (codePage == 65001 && replacements == 0 && nonAscii > 0)
    score += 35 + nonAscii * 4;

  // Long runs of non-ASCII Latin-1 letters strongly suggest mojibake.
  if (codePage == 1252 && maxLatinAccentedRun >= 4)
    score -= maxLatinAccentedRun * 5;

  // Consistent Cyrillic words boost CP1251.
  if (codePage == 1251 && cyrillicCount >= 3 && replacements == 0)
    score += 10;

  // Genuine Japanese text with Kana strongly favors Shift-JIS over other CJK.
  if (codePage == 932 && kanaCount > 0 && replacements == 0)
    score += 12;

  // Genuine Korean text with Hangul strongly favors CP949.
  if (codePage == 949 && hangulCount > 0 && replacements == 0)
    score += 12;

  // Zero replacement chars on multi-byte CJK code pages is a positive signal.
  if ((codePage == 936 || codePage == 950 || codePage == 932 ||
       codePage == 949) &&
      replacements == 0 && (cjkCount + kanaCount + hangulCount) > 0) {
    score += 10;
  }

  return score;
}

QString makePreview(const QString &decoded) {
  QString out;
  out.reserve(qMin<qsizetype>(decoded.size(), 96));
  for (QChar ch : decoded) {
    const ushort u = ch.unicode();
    if (u == '\r' || u == '\n' || u == '\t')
      out += QLatin1Char(' ');
    else if (u < 0x20 || (u >= 0x7F && u <= 0x9F))
      out += QLatin1Char(' ');
    else
      out += ch;
  }
  out = out.trimmed();
  if (out.size() > 80) {
    out.truncate(79);
    out += QChar(0x2026);
  }
  return out;
}

} // namespace

QList<LegacyCandidate> detectLegacyEncodings(const QList<QByteArray> &samples) {
  QByteArray combined;
  constexpr qsizetype kMaxBytes = 4096;
  for (const auto &sample : samples) {
    if (sample.isEmpty())
      continue;
    if (!combined.isEmpty()) {
      if (combined.size() + 3 >= kMaxBytes)
        break;
      combined.append(" | ");
    }
    const qsizetype remain = kMaxBytes - combined.size();
    if (sample.size() <= remain) {
      combined.append(sample);
    } else {
      combined.append(sample.first(remain));
      break;
    }
  }
  if (combined.isEmpty())
    return {};

  struct CandidateSpec {
    int codePage;
    const char *label;
  };
  static constexpr CandidateSpec kCandidates[] = {
      {65001, "UTF-8"},
      {936, "GBK (936)"},
      {950, "Big5 (950)"},
      {932, "Japanese (932)"},
      {949, "Korean (949)"},
      {1252, "Western (1252)"},
      {1251, "Cyrillic (1251)"},
  };

  QList<LegacyCandidate> results;
  results.reserve(int(std::size(kCandidates)));
  for (const auto &spec : kCandidates) {
    try {
      const QString decoded = detail::decodeLegacy(combined, spec.codePage);
      LegacyCandidate cand;
      cand.codePage = spec.codePage;
      cand.label = QString::fromLatin1(spec.label);
      cand.preview = makePreview(decoded);
      cand.score = scoreDecodedText(decoded, spec.codePage);
      results.append(std::move(cand));
    } catch (const std::invalid_argument &) {
      // Skip code pages unsupported by the host iconv/OS.
    }
  }

  std::stable_sort(results.begin(), results.end(),
                   [](const LegacyCandidate &a, const LegacyCandidate &b) {
                     return a.score > b.score;
                   });
  return results;
}

} // namespace lnk
