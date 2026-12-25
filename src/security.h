#pragma once

#include "lnk.h"

namespace lnk {

enum class RiskLevel { Clean = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

struct Finding {
  RiskLevel severity = RiskLevel::Low;
  QString ruleId;
  QString title;
  QString detail;
};

struct AuditReport {
  RiskLevel level = RiskLevel::Clean;
  int score = 0;
  QList<Finding> findings;
};

QString riskLevelName(RiskLevel level);
AuditReport audit(const Report &report, const QString &fileName = {},
                  QByteArrayView rawBytes = {});

} // namespace lnk
