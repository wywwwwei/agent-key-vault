import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import enMessages from "./locales/en.json";
import zhMessages from "./locales/zh-CN.json";

export type UiLocale = "en" | "zh";
export type MessageKey = keyof typeof enMessages;

const LOCALE_STORAGE_KEY = "akv_ui_locale";
const DICTIONARIES: Record<UiLocale, Record<string, string>> = {
  en: enMessages,
  zh: zhMessages,
};

function readInitialLocale(): UiLocale {
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // Storage unavailable: fall back to default in-memory locale
  }
  return "en";
}

export function translateMessage(
  locale: UiLocale,
  key: MessageKey | string,
  params?: Record<string, string | number>
): string {
  const dict = DICTIONARIES[locale] ?? DICTIONARIES.en;
  let template = dict[key] ?? DICTIONARIES.en[key as MessageKey] ?? String(key);
  if (params) {
    for (const [paramKey, value] of Object.entries(params)) {
      template = template.replaceAll(`{{${paramKey}}}`, String(value));
    }
  }
  return template;
}

interface I18nContextValue {
  locale: UiLocale;
  setLocale: (next: UiLocale) => void;
  toggleLocale: () => void;
  t: (key: MessageKey | string, params?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocaleState] = useState<UiLocale>(readInitialLocale);

  const setLocale = useCallback((next: UiLocale) => {
    setLocaleState(next);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // In-memory switching still works when storage is unavailable
    }
  }, []);

  const toggleLocale = useCallback(() => {
    setLocale(locale === "en" ? "zh" : "en");
  }, [locale, setLocale]);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
      document.title = translateMessage(locale, "app.title");
    }
  }, [locale]);

  const t = useCallback(
    (key: MessageKey | string, params?: Record<string, string | number>) =>
      translateMessage(locale, key, params),
    [locale]
  );

  const value = useMemo(
    () => ({ locale, setLocale, toggleLocale, t }),
    [locale, setLocale, toggleLocale, t]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    return {
      locale: "en",
      setLocale: () => {},
      toggleLocale: () => {},
      t: (key, params) => translateMessage("en", key, params),
    };
  }
  return ctx;
}
