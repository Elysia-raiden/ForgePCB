// 作为 eda.js run 的异步函数体执行。不保存，不选取多块 PCB 中的任意一块。
const sheets = await pagesOf();
const boards = await pcbsOf();
if (!Array.isArray(sheets) || !sheets.length || !Array.isArray(boards) || boards.length !== 1) {
  throw Error("准备：要求原生页列表中的至少一页原理图和唯一 PCB");
}
function uuidAt(list, i, label) {
  const where = "准备：" + label + "[" + i + "]";
  if (!Object.prototype.hasOwnProperty.call(list, i)) throw Error(where + " 缺少原生文档条目");
  const row = list[i];
  const uuid = row && typeof row === "object" && !Array.isArray(row) &&
    Object.prototype.hasOwnProperty.call(row, "uuid") ? row.uuid : undefined;
  if (typeof uuid !== "string" || !uuid || uuid.trim() !== uuid) throw Error(where + " 缺少明确的文档 UUID");
  return uuid;
}
// 首个打开动作前核对全量目标，仅保留这次观察到的原生文档身份。
const board = uuidAt(boards, 0, "PCB");
const seen = new Set([board]);
const pageIds = [];
for (let i = 0, count = sheets.length; i < count; i++) {
  const uuid = uuidAt(sheets, i, "原理图");
  if (seen.has(uuid)) throw Error("准备：原理图和 PCB 文档 UUID 不能重复");
  seen.add(uuid);
  pageIds.push(uuid);
}
const editor = eda.dmt_EditorControl;
async function activate(uuid, label) {
  const tab = await editor.openDocument(uuid);
  if (typeof tab !== "string" || !tab.trim()) throw Error("打开" + label + "未获得标签 ID");
  if ((await editor.activateDocument(tab)) !== true) throw Error(label + "激活未确认");
  if ((await editor.waitForDocumentReady(tab)) !== true) throw Error(label + "就绪未确认");
}
async function exportFile(api, label) {
  const file = await api.getNetlistFile(label, "JLCEDA");
  if (!file) throw new Error(label + " 未返回网表");
  return JSON.parse(await file.text());
}
async function review(api) {
  const pass = await api.check(true, false, false);
  const issues = await api.check(true, false, true);
  if (typeof pass !== "boolean" || !Array.isArray(issues)) throw Error("DRC 结果格式不明");
  return {pass, issues};
}
for (const uuid of pageIds) await activate(uuid, "原理图");
const stable = await eda.sch_Document.waitForAllDocsConsistent({timeoutMs: 60000});
if (!stable || typeof stable !== "object" || Array.isArray(stable) ||
    !Object.prototype.hasOwnProperty.call(stable, "ok") || stable.ok !== true || stable.timeout === true) {
  throw Error(stable?.timeout === true ? "原理图同步超时" : "原理图一致性未确认");
}
const sch = await exportFile(eda.sch_ManufactureData, "schematic");
const schematic = __args.drc ? await review(eda.sch_Drc) : null;
await activate(board, "PCB");
const pcb = await exportFile(eda.pcb_ManufactureData, "board");
if (!__args.drc) return {sch, pcb};
const doc = eda.pcb_Document;
if (await doc.getCalculatingRatlineStatus() !== "active") {
  if (!await doc.startCalculatingRatline()) throw Error("无法启动飞线计算");
}
const layout = await review(eda.pcb_Drc);
if (await doc.getCalculatingRatlineStatus() !== "active") throw Error("飞线计算未启用");
const ratlines = await doc.getRatlines({limit:100});
if (__args.ground) {
  const pours = await eda.pcb_PrimitivePour.getAll("GND", 2);
  const filled = pours.length === 1 && await pours[0].getCopperRegion();
  if (!filled || !filled.getState_PourFills().length) throw Error("重新打开后未读到底面地铜");
  const poses = (await eda.pcb_PrimitiveComponent.getAll()).map(p => ({
    ref:p.getState_Designator(), layer:p.getState_Layer(), locked:p.getState_PrimitiveLock(),
    x:p.getState_X(), y:p.getState_Y(), angle:p.getState_Rotation()
  }));
  return {sch, pcb, poses, drc:{schematic, layout, ratlines}, groundFills:filled.getState_PourFills().length};
}
return {sch, pcb, drc:{schematic, layout, ratlines}};
