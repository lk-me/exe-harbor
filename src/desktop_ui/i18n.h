#pragma once

#include <QDialogButtonBox>
#include <QLocale>
#include <QPushButton>
#include <QString>
#include <QStringList>

namespace ExeHarborGui {

enum class UiLanguage {
    Zh,
    En,
};

inline UiLanguage detectUiLanguage()
{
    auto parseTag = [](const QString &raw) -> int {
        const QString t = raw.trimmed().toLower();
        if (t.isEmpty())
            return 0;
        if (t.startsWith(QStringLiteral("zh")))
            return 1;
        return 2;
    };

    if (const int v = parseTag(qEnvironmentVariable("EXEHARBOR_LANG")))
        return v == 1 ? UiLanguage::Zh : UiLanguage::En;
    if (const int v = parseTag(qEnvironmentVariable("LC_ALL")))
        return v == 1 ? UiLanguage::Zh : UiLanguage::En;
    if (const int v = parseTag(qEnvironmentVariable("LC_MESSAGES")))
        return v == 1 ? UiLanguage::Zh : UiLanguage::En;

    const QString langList = qEnvironmentVariable("LANGUAGE").trimmed();
    if (!langList.isEmpty()) {
        for (const QString &part : langList.split(QLatin1Char(':'), QString::SkipEmptyParts)) {
            if (const int v = parseTag(part))
                return v == 1 ? UiLanguage::Zh : UiLanguage::En;
        }
    }

    if (const int v = parseTag(qEnvironmentVariable("LANG")))
        return v == 1 ? UiLanguage::Zh : UiLanguage::En;

    return QLocale::system().language() == QLocale::Chinese ? UiLanguage::Zh : UiLanguage::En;
}

inline bool isChineseUi()
{
    return detectUiLanguage() == UiLanguage::Zh;
}

inline QString uiLanguageCode()
{
    return isChineseUi() ? QStringLiteral("zh-CN") : QStringLiteral("en-US");
}

inline QString bi(const QString &zh, const QString &en)
{
    return isChineseUi() ? zh : en;
}

inline QString bi(const char *zhUtf8, const char *enUtf8)
{
    return isChineseUi() ? QString::fromUtf8(zhUtf8) : QString::fromUtf8(enUtf8);
}

inline void localizeButtonBox(QDialogButtonBox *box)
{
    if (!box)
        return;
    const auto set = [&](QDialogButtonBox::StandardButton btn, const char *zh, const char *en) {
        if (QPushButton *p = box->button(btn))
            p->setText(bi(zh, en));
    };
    set(QDialogButtonBox::Ok, "确定", "OK");
    set(QDialogButtonBox::Cancel, "取消", "Cancel");
    set(QDialogButtonBox::Close, "关闭", "Close");
    set(QDialogButtonBox::Save, "保存", "Save");
    set(QDialogButtonBox::Yes, "是", "Yes");
    set(QDialogButtonBox::No, "否", "No");
    set(QDialogButtonBox::Apply, "应用", "Apply");
    set(QDialogButtonBox::Reset, "重置", "Reset");
}

} // namespace ExeHarborGui
