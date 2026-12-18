// 作为 eda.js run 的异步函数体执行。不保存，不选取多块 PCB 中的任意一块。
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
if (target && (!__args.drc || !__args.ground || !__args.ground_geometry)) {
  throw Error("明确覆铜目标需要同次 DRC 和原生几何");
}
function groundEndpoint(netlist) {
  if (netlist?.version !== "2.0.0" || !netlist.components ||
      typeof netlist.components !== "object" || Array.isArray(netlist.components)) {
    throw Error("覆铜目标缺少当前原生网表");
  }
  const rows = Object.values(netlist.components);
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
async function readNativeNetlist(api, label, side) {
  let text;
  try {
    const file = await api.getNetlistFile(label, "JLCEDA");
    text = await file?.text();
  } catch {
    throw Error(side + " 原生网表 读取失败");
  }
  if (typeof text !== "string") throw Error(side + " 原生网表 未返回文本");
  const invalid = () => {throw Error(side + " 原生网表 JSON 格式无效");};
  // 先扫描 JSON 结构：对象各自拥有键集合，数组只标记层级。合法 JSON 中，
  // 对象内紧接冒号的字符串 token 才是键；其余语法交给原生解析器。
  const frames = [];
  for (let i = 0; i < text.length;) {
    const token = text[i++];
    if (token === "{") frames.push(new Set());
    else if (token === "[") frames.push(null);
    else if (token === "}") {
      if (!frames.pop()) invalid();
    } else if (token === "]") {
      if (frames.pop() !== null) invalid();
    } else if (token === '"') {
      const start = i - 1;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === "\\") i++;
        i++;
      }
      if (i >= text.length) invalid();
      i++;
      const keys = frames[frames.length - 1];
      if (!keys) continue;
      let next = i;
      while (next < text.length && " \t\r\n".includes(text[next])) next++;
      if (text[next] !== ":") continue;
      let key;
      // 只解码单个键 token；此时尚未解析对象，不会丢失任何键。
      try { key = JSON.parse(text.slice(start, i)); }
      catch { invalid(); }
      if (keys.has(key)) throw Error(side + " 原生网表 JSON 对象键重复");
      keys.add(key);
    }
  }
  if (frames.length) invalid();
  try { return JSON.parse(text); }
  catch { invalid(); }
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
const sch = await readNativeNetlist(eda.sch_ManufactureData, "schematic", "原理图");
const schematic = __args.drc ? await review(eda.sch_Drc) : null;
await activate(board, "PCB");
const pcb = await readNativeNetlist(eda.pcb_ManufactureData, "board", "PCB");
if (target) {
  groundEndpoint(sch);
  groundEndpoint(pcb);
}
if (!__args.drc) return {sch, pcb};
const doc = eda.pcb_Document;
if (await doc.getCalculatingRatlineStatus() !== "active") {
  if (!await doc.startCalculatingRatline()) throw Error("无法启动飞线计算");
}
const layout = await review(eda.pcb_Drc);
if (await doc.getCalculatingRatlineStatus() !== "active") throw Error("飞线计算未启用");
const ratlines = await doc.getRatlines({limit:100});
if (__args.ground) {
  const pours = __args.ground_geometry ? await eda.pcb_PrimitivePour.getAll()
    : await eda.pcb_PrimitivePour.getAll("GND", 2);
  if (!Array.isArray(pours) || pours.length !== 1 || !Object.prototype.hasOwnProperty.call(pours, 0)) {
    throw Error("重新打开后未读到唯一原生覆铜对象");
  }
  const border = pours[0];
  const filled = border && await border.getCopperRegion();
  const fills = filled && filled.getState_PourFills();
  if (!Array.isArray(fills)) throw Error("重新打开后未读到底面地铜记录数组");
  const count = fills.length;
  if (!count) throw Error("重新打开后未读到底面地铜记录数组");
  const members = [];
  for (let i = 0; i < count; i++) {
    const slot = Object.getOwnPropertyDescriptor(fills, i);
    const row = slot && fills[i];
    if (!row || typeof row !== "object" || Array.isArray(row)) throw Error("底面地铜记录含空位或非记录项");
    members.push(row);
  }
  function checkMembers() {
    if (fills.length !== count || members.some((row, i) =>
        !Object.prototype.hasOwnProperty.call(fills, i) || fills[i] !== row)) {
      throw Error("底面地铜集合在观察期间变化");
    }
  }
  let groundGeometry, checkFields;
  if (__args.ground_geometry) {
    // 只用重新打开的客户端对象；不从保存文件、请求或计数拼出观测。
    // 先核自有索引，再逐项复制。保留原始层级和顺序，不让序列化补洞，
    // 也不让读取后续图形时发生的修改替换已经观测到的路径。
    const copyPath = (source, field, contours) => {
      if (!Array.isArray(source)) throw Error(field + " 不是原生路径数组");
      const count = source.length;
      if (!count) throw Error(field + " 原生路径为空");
      const snapshot = [];
      for (let i = 0; i < count; i++) {
        const at = field + "[" + i + "]";
        if (!Object.prototype.hasOwnProperty.call(source, i)) throw Error(at + " 缺少原生路径自有索引");
        const item = source[i];
        if (contours && Array.isArray(item)) {
          snapshot.push(copyPath(item, at, false));
        } else if (typeof item === "number" || typeof item === "string") {
          snapshot.push(item);
        } else {
          throw Error(at + " 不是原生路径标量");
        }
      }
      return snapshot;
    };
    // 命令、参数、坐标和覆盖仍由封存前门禁判定；这里不重算几何。
    // 逐项先绑定同次实铺记录的字段/取源方法。复查可见字段槽，不为比对再触发
    // accessor（合法 getter 可返回新包装对象），也不把复查值或第二次读回当证据。
    function capture(object, key) {
      function locate() {
        for (let owner = object; owner; owner = Object.getPrototypeOf(owner)) {
          const slot = Object.getOwnPropertyDescriptor(owner, key);
          if (slot) return {owner, slot};
        }
        return {owner:null, slot:{}};
      }
      const {owner, slot} = locate();
      const data = "value" in slot;
      return {data, read() {return data ? slot.value : slot.get?.call(object);}, unchanged() {
        const current = locate();
        return current.owner === owner && ("value" in current.slot) === ("value" in slot) &&
          Object.is(current.slot.value, slot.value) && current.slot.get === slot.get && current.slot.set === slot.set;
      }};
    }
    const bindings = members.map(row => ({
      id:capture(row, "id"), fill:capture(row, "fill"),
      width:capture(row, "lineWidth"), path:capture(row, "path")
    }));
    // 常规的数据字段没有 getter；先绑定其中已经可见的方法，再解析访问器。
    const sources = [];
    const bindPath = (path, i) => {
      const polygon = path.read();
      if (!polygon || typeof polygon !== "object") throw Error("缺少原生实铺路径对象");
      sources[i] = {polygon, method:capture(polygon, "getSource")};
    };
    for (const data of [true, false]) {
      bindings.forEach(({path}, i) => {if (path.data === data) bindPath(path, i);});
    }
    const records = bindings.map(({id, fill, width}, i) => {
      const {polygon, method} = sources[i];
      const item = {id:id.read(), fill:fill.read(), strokeWidth:width.read()};
      const readSource = method.read();
      if (typeof item.id !== "string" || typeof item.fill !== "boolean" ||
          typeof item.strokeWidth !== "number" || typeof readSource !== "function") {
        throw Error("缺少明确的原生实铺字段或路径");
      }
      return {...item, path:() => readSource.call(polygon)};
    });
    checkFields = () => {
      if (bindings.some(row => Object.values(row).some(field => !field.unchanged())) ||
          sources.some(({method}) => !method.unchanged())) {
        throw Error("底面地铜记录字段在观察期间变化");
      }
    };
    checkMembers();
    checkFields();
    groundGeometry = {
      schema:1, pour_id:border.getState_PrimitiveId(), parent_id:filled.getState_PourPrimitiveId(),
      net:border.getState_Net(), layer:border.getState_Layer(),
      boundary:copyPath(border.getState_ComplexPolygon()?.getSource?.(), "groundGeometry.boundary", true),
      fills:records.map(({id, fill, strokeWidth, path}, i) => ({id, fill, strokeWidth,
                         path:copyPath(path(), "groundGeometry.fills[" + i + "].path", true)}))
    };
  }
  const poses = (await eda.pcb_PrimitiveComponent.getAll()).map(p => ({
    ref:p.getState_Designator(), layer:p.getState_Layer(), locked:p.getState_PrimitiveLock(),
    x:p.getState_X(), y:p.getState_Y(), angle:p.getState_Rotation()
  }));
  checkMembers();
  checkFields?.();
  return {sch, pcb, poses, drc:{schematic, layout, ratlines}, groundFills:count,
          ...(groundGeometry ? {groundGeometry} : {})};
}
return {sch, pcb, drc:{schematic, layout, ratlines}};
