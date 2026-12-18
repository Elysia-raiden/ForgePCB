// 仅供新生成的双层单板草稿。矩形源数组用左上角，Y 轴向上。
const boards = await pcbsOf();
if (boards.length !== 1) throw Error("要求单板");
const editor = eda.dmt_EditorControl;
const tab = await editor.openDocument(boards[0].uuid);
if (!tab || !await editor.activateDocument(tab) || !await editor.waitForDocumentReady(tab)) {
  throw Error("PCB 未就绪");
}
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
if (!await eda.pcb_Document.save()) throw Error("保存失败");
return {fills:count};
