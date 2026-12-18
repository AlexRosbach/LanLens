import { byLanguage, type TextRows } from './rows'

// Texts of the cleanup for certificate copies in i-doit.
const rows = {
  ic_title: ['Duplicate certificates in i-doit', 'Doppelte Zertifikate in i-doit', 'Certificati duplicati in i-doit', 'i-doit 中的重复证书'],
  ic_hint: ['Earlier versions could create the same certificate several times. LanLens finds these copies and archives them if you want. Archived entries can be restored in i-doit.', 'Frühere Versionen konnten dasselbe Zertifikat mehrfach anlegen. LanLens findet diese Kopien und archiviert sie auf Wunsch. Archivierte Einträge lassen sich in i-doit wiederherstellen.', 'Le versioni precedenti potevano creare più volte lo stesso certificato. LanLens trova queste copie e, se vuoi, le archivia. Le voci archiviate possono essere ripristinate in i-doit.', '早期版本可能多次创建同一证书。LanLens 会找到这些副本并按需归档。已归档的条目可在 i-doit 中恢复。'],
  ic_search: ['Search for duplicates', 'Nach Doppelten suchen', 'Cerca duplicati', '搜索重复项'],
  ic_search_again: ['Search again', 'Erneut suchen', 'Cerca di nuovo', '重新搜索'],
  ic_progress: ['{current} of {total} devices checked', '{current} von {total} Geräten geprüft', '{current} di {total} dispositivi controllati', '已检查 {current} / {total} 台设备'],
  ic_starting: ['Waiting for i-doit', 'Warten auf i-doit', 'In attesa di i-doit', '正在等待 i-doit'],
  ic_none: ['No duplicate certificates found', 'Keine doppelten Zertifikate gefunden', 'Nessun certificato duplicato trovato', '未找到重复证书'],
  ic_none_hint: ['{total} linked devices were checked.', '{total} verknüpfte Geräte wurden geprüft.', 'Sono stati controllati {total} dispositivi collegati.', '已检查 {total} 台关联设备。'],
  ic_found: ['Copies found: {copies}. The oldest entry of each certificate stays.', 'Gefundene Kopien: {copies}. Der älteste Eintrag jedes Zertifikats bleibt.', 'Copie trovate: {copies}. La voce più vecchia di ogni certificato rimane.', '找到副本:{copies}。每个证书最早的条目会保留。'],
  ic_unclear: ['Entries without an expiration date: {count}. They could be copies or renewals, so LanLens leaves them alone.', 'Einträge ohne Ablaufdatum: {count}. Das können Kopien oder Erneuerungen sein, deshalb fasst LanLens sie nicht an.', 'Voci senza data di scadenza: {count}. Possono essere copie o rinnovi, quindi LanLens non le modifica.', '没有到期日期的条目:{count}。它们可能是副本或续期,因此 LanLens 不会处理。'],
  ic_errors: ['Could not be read or changed: {count}', 'Nicht lesbar oder änderbar: {count}', 'Non leggibili o modificabili: {count}', '无法读取或更改:{count}'],
  ic_stopped: ['i-doit stopped answering. Not checked: {count}', 'i-doit hat nicht mehr geantwortet. Nicht geprüft: {count}', 'i-doit non ha più risposto. Non controllati: {count}', 'i-doit 停止响应。未检查:{count}'],
  ic_certificate: ['Certificate', 'Zertifikat', 'Certificato', '证书'],
  ic_expires: ['Expires', 'Läuft ab', 'Scade', '到期'],
  ic_keep: ['Stays', 'Bleibt', 'Rimane', '保留'],
  ic_entry: ['Entry {id}', 'Eintrag {id}', 'Voce {id}', '条目 {id}'],
  ic_copies: ['Copies', 'Kopien', 'Copie', '副本'],
  ic_select: ['Select {name} on {device}', '{name} auf {device} auswählen', 'Seleziona {name} su {device}', '选择 {device} 上的 {name}'],
  ic_select_all: ['Select all', 'Alle auswählen', 'Seleziona tutto', '全选'],
  ic_shown: ['{shown} of {total} certificates', '{shown} von {total} Zertifikaten', '{shown} di {total} certificati', '{shown} / {total} 个证书'],
  ic_archive: ['Archive copies ({count})', 'Kopien archivieren ({count})', 'Archivia copie ({count})', '归档副本 ({count})'],
  ic_confirm: ['Archive copies in i-doit?', 'Kopien in i-doit archivieren?', 'Archiviare le copie in i-doit?', '在 i-doit 中归档副本?'],
  ic_confirm_text: ['LanLens archives {copies} certificate entries on {devices} devices. The oldest entry of each certificate stays. Nothing is deleted.', 'LanLens archiviert {copies} Zertifikatseinträge auf {devices} Geräten. Der älteste Eintrag jedes Zertifikats bleibt. Gelöscht wird nichts.', 'LanLens archivia {copies} voci di certificato su {devices} dispositivi. La voce più vecchia di ogni certificato rimane. Nulla viene eliminato.', 'LanLens 将归档 {devices} 台设备上的 {copies} 个证书条目。每个证书最早的条目会保留。不会删除任何内容。'],
  ic_confirm_check: ['Each entry is checked again right before it is archived.', 'Jeder Eintrag wird unmittelbar vor dem Archivieren noch einmal geprüft.', 'Ogni voce viene ricontrollata subito prima dell\'archiviazione.', '每个条目在归档前都会再次检查。'],
  ic_done: ['Archived copies: {count}', 'Archivierte Kopien: {count}', 'Copie archiviate: {count}', '已归档副本:{count}'],
  ic_changed: ['Skipped because the entry has changed since the search: {count}', 'Übersprungen, weil sich der Eintrag seit der Suche geändert hat: {count}', 'Saltate perché la voce è cambiata dopo la ricerca: {count}', '因条目在搜索后已更改而跳过:{count}'],
  ic_failed: ['The duplicate search failed', 'Die Suche nach Doppelten ist fehlgeschlagen', 'La ricerca dei duplicati non è riuscita', '重复项搜索失败'],
} satisfies TextRows

export const idoitTexts = byLanguage(rows)
