#pragma once

#include "batch.h"
#include "diff.h"
#include "jumplist.h"
#include "lnk.h"
#include "security.h"

namespace lnk {

QByteArray toJson(const Report &report, const AuditReport &audit,
                  const QString &fileName = {});
QString toMarkdown(const Report &report, const AuditReport &audit,
                   const QString &fileName = {});
QByteArray batchToJson(const QList<BatchItem> &items);
QString batchToCsv(const QList<BatchItem> &items);
QString batchToMarkdown(const QList<BatchItem> &items);
QByteArray diffToJson(const DiffReport &diff);
QString diffToMarkdown(const DiffReport &diff);
QByteArray jumpListToJson(const JumpListReport &jl);

} // namespace lnk
