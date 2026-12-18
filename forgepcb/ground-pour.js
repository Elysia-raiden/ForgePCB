// 仅供新生成的双层单板草稿。矩形源数组用左上角，Y 轴向上。
const boards = await pcbsOf();
if (!Array.isArray(boards) || boards.length !== 1 ||
    !Object.prototype.hasOwnProperty.call(boards, 0)) throw Error("准备：要求唯一 PCB 原生记录");
const pcb = boards[0];
const uuid = pcb && typeof pcb === "object" && !Array.isArray(pcb) &&
  Object.prototype.hasOwnProperty.call(pcb, "uuid") ? pcb.uuid : undefined;
if (typeof uuid !== "string" || !uuid || uuid.trim() !== uuid) throw Error("准备：PCB 缺少明确的文档 UUID");
const editor = eda.dmt_EditorControl;
const tab = await editor.openDocument(uuid);
if (typeof tab !== "string" || !tab.trim()) throw Error("打开 PCB 未获得标签 ID");
if ((await editor.activateDocument(tab)) !== true) throw Error("PCB 激活未确认");
if ((await editor.waitForDocumentReady(tab)) !== true) throw Error("PCB 就绪未确认");
const {width, height} = __args;
if (![width,height].every(v => Number.isFinite(v) && v > 100)) throw Error("板框尺寸无效");
const api = eda.pcb_PrimitivePour;
const pours = await api.getAll();
if (!Array.isArray(pours)) throw Error("未读到已有覆铜记录数组");
if (pours.length !== 0) throw Error("不能覆盖已有覆铜");
const margin = __args.groundMarginMil;
if (!Number.isFinite(margin) || margin <= 0 || 2 * margin >= Math.min(width,height)) {
  throw Error("覆铜边界间距无效");
}
const poly = eda.pcb_MathPolygon.createPolygon(
  ["R", margin, height-margin, width-2*margin, height-2*margin, 0, 0]);
const border = await api.create("GND", 2, poly, "solid", false, "GND", 1, 10, false);
if (!border) throw Error("未创建地平面边界");
const filled = await border.rebuildCopperRegion();
if (!filled) throw Error("底面未生成实铜");
const fills = filled.getState_PourFills();
if (!Array.isArray(fills)) throw Error("未读到底面地铜记录数组");
const count = fills.length;
if (count === 0) throw Error("底面未生成实铜");
for (let i = 0; i < count; i++) {
  if (!Object.prototype.hasOwnProperty.call(fills, i)) throw Error("底面地铜记录含空位");
  const row = fills[i];
  if (!row || typeof row !== "object" || Array.isArray(row)) throw Error("底面地铜记录含非记录项");
}
// 只回报保存前这次原生读取核验的数量；不是几何或连通性证据。
let saved;
try {
  saved = await eda.pcb_Document.save();
} catch {
  throw Error("PCB 保存异常：未确认保存结果");
}
if (saved === false) throw Error("PCB 保存失败：客户端未确认成功");
if (saved !== true) throw Error("PCB 保存应答无效：未确认保存结果");
return {fills:count};
