// 仅供新生成的双层单板草稿。矩形源数组用左上角，Y 轴向上。
const target = (() => {
  if (!Object.prototype.hasOwnProperty.call(__args, "ground_target")) return null;
  const row = __args.ground_target;
  if (!row || typeof row !== "object" || Array.isArray(row) || Object.keys(row).length !== 3 ||
      !["net", "object_id", "pin"].every(key => Object.prototype.hasOwnProperty.call(row, key) &&
        typeof row[key] === "string" && row[key] && row[key].trim() === row[key] && !/[\p{C}\p{Zl}\p{Zp}]/u.test(row[key]))) {
    throw Error("覆铜目标需要原名网络、稳定身份及精确字符串脚号");
  }
  return {net:row.net, object_id:row.object_id, pin:row.pin};
})();
const defaultBottom = Object.prototype.hasOwnProperty.call(__args, "require_bottom_gnd");
if (defaultBottom && (__args.require_bottom_gnd !== true || target)) throw Error("双面默认 GND 声明冲突");
function nativeRows(netlist) {
  if (netlist?.version !== "2.0.0" || !netlist.components ||
      typeof netlist.components !== "object" || Array.isArray(netlist.components)) {
    throw Error("覆铜目标缺少当前原生网表");
  }
  return Object.values(netlist.components);
}
function groundEndpoint(rows, target) {
  const matches = rows.filter(row => row?.props?.["Unique ID"] === target.object_id);
  const ref = matches[0]?.props?.Designator;
  const pins = matches[0]?.pinInfoMap;
  if (matches.length !== 1 || typeof ref !== "string" || !ref ||
      rows.filter(row => row?.props?.Designator === ref).length !== 1 || !pins ||
      typeof pins !== "object" || Array.isArray(pins) || !Object.prototype.hasOwnProperty.call(pins, target.pin) ||
      pins[target.pin]?.number !== target.pin || pins[target.pin]?.net !== target.net) {
    throw Error("原生网表的覆铜目标网络或稳定端点不符");
  }
  return ref;
}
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
if (target || defaultBottom) {
  const native = await eda.pcb_ManufactureData.getNetlistFile("board", "JLCEDA");
  if (!native) throw Error("未读到实际 PCB 的覆铜目标网表");
  const rows = nativeRows(JSON.parse(await native.text()));
  // UID + exact pin prove the endpoint; the unique display reference only
  // joins a native instance to its separately observed copper face.
  const refs = new Set();
  if (target) {
    refs.add(groundEndpoint(rows, target));
  } else {
    for (const row of rows) {
      const pins = row?.pinInfoMap;
      const uid = row?.props?.["Unique ID"];
      if (typeof uid !== "string" || !uid || !pins || typeof pins !== "object" || Array.isArray(pins)) continue;
      const hit = Object.entries(pins).find(([pin, info]) => pin && info?.number === pin && info?.net === "GND");
      if (hit) refs.add(groundEndpoint(rows, {net:"GND", object_id:uid, pin:hit[0]}));
    }
  }
  const components = await eda.pcb_PrimitiveComponent.getAll();
  const confirmed = Array.isArray(components) && [...refs].some(ref => {
    const found = components.filter(row => row?.getState_Designator?.() === ref);
    return found.length === 1 && found[0].getState_Layer?.() === 2;
  });
  if (!confirmed) throw Error("实际 PCB 覆铜目标不是唯一底面端点");
}

const net = target ? target.net : "GND";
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
const border = await api.create(net, 2, poly, "solid", false, net, 1, 10, false);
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
