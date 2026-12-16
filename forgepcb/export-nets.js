// 作为 eda.js run 的异步函数体执行。不保存，不选取多块 PCB 中的任意一块。
const sheets = await pagesOf();
const boards = await pcbsOf();
if (!sheets.length || boards.length !== 1) {
  throw new Error("要求至少一页原理图且恰好一块 PCB");
}
const editor = eda.dmt_EditorControl;
async function activate(doc) {
  const id = await editor.openDocument(doc.uuid);
  if (!id || !await editor.activateDocument(id) || !await editor.waitForDocumentReady(id)) {
    throw new Error("未能激活并确认文档就绪：" + doc.uuid);
  }
}
async function exportFile(api, label) {
  const file = await api.getNetlistFile(label, "JLCEDA");
  if (!file) throw new Error(label + " 未返回网表");
  return JSON.parse(await file.text());
}
for (const page of sheets) await activate(page);
const stable = await eda.sch_Document.waitForAllDocsConsistent({timeoutMs: 60000});
if (!stable.ok) throw new Error(stable.timeout ? "原理图同步超时" : "原理图同步不可用");
const sch = await exportFile(eda.sch_ManufactureData, "schematic");
await activate(boards[0]);
const pcb = await exportFile(eda.pcb_ManufactureData, "board");
return {sch, pcb};
