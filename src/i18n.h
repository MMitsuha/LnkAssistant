#pragma once

#include <QString>

namespace lnk {

enum class Language { English, Chinese };

void installLanguage(Language lang);
Language currentLanguage();
Language loadSavedLanguage();
void saveLanguage(Language lang);
QString trText(const char *english);

} // namespace lnk
