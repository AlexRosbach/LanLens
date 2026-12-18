/** One row per text, so a missing translation is a type error: English, German, Italian, Chinese. */
export type TextRows = Record<string, readonly [string, string, string, string]>

export function byLanguage<T extends TextRows>(rows: T) {
  const column = (index: 0 | 1 | 2 | 3) => Object.fromEntries(Object.entries(rows).map(([key, texts]) => [key, texts[index]])) as Record<keyof T, string>
  return { en: column(0), de: column(1), it: column(2), zh: column(3) }
}
