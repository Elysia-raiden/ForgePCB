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
if ((await api.getAll()).length !== 0) throw Error("不能覆盖已有覆铜");
const margin = __args.groundMarginMil;
if (!Number.isFinite(margin) || margin <= 0 || 2 * margin >= Math.min(width,height)) {
  throw Error("覆铜边界间距无效");
}
const poly = eda.pcb_MathPolygon.createPolygon(
  ["R", margin, height-margin, width-2*margin, height-2*margin, 0, 0]);
const border = await api.create("GND", 2, poly, "solid", false, "GND", 1, 10, false);
if (!border) throw Error("未创建地平面边界");
const filled = await border.rebuildCopperRegion();
if (!filled || !filled.getState_PourFills().length) throw Error("底面未生成实铜");
if (!await eda.pcb_Document.save()) throw Error("保存失败");
return {fills:filled.getState_PourFills().length};
