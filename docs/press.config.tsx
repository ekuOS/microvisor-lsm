import { getCollection } from "astro:content";
import { toFumadocsSource } from "@fumadocs/astro/source";
import { createPress } from "@fumapress/astro/config";
import { defineI18n } from "fumadocs-core/i18n";
import { uiTranslations } from "fumadocs-ui/i18n";

const i18n = defineI18n({
  languages: ["en", "ja", "zh-CN"],
  defaultLanguage: "en",
  parser: "dir",
  fallbackLanguage: null,
});

const translations = i18n.translations().extend(uiTranslations()).add({
  en: { displayName: "English" },
  ja: { displayName: "日本語" },
  "zh-CN": { displayName: "简体中文" },
});

export default createPress(
  toFumadocsSource(await getCollection("docs"), await getCollection("meta")),
  { i18n },
).config({
  site: { name: "Microvisor" },
  ui: {
    translations,
    layoutProps: { githubUrl: "https://github.com/ekuOS/microvisor-lsm" },
    renderPage(props) {
      return props.renderDefault({
        layout: "notebook",
        layoutProps: { nav: { mode: "top" } },
      });
    },
  },
});
