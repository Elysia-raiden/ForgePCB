// 仅从已打开的 PCB 获取本地文件，不调用云端分析或下单接口。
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
const api = eda.pcb_ManufactureData;
async function bytes(file) {
  if (!file || !file.size) throw Error("制造文件为空");
  const data = new Uint8Array(await file.arrayBuffer());
  let result = "";
  for (let offset=0; offset<data.length; offset+=16384) {
    result += String.fromCharCode(...data.subarray(offset, offset+16384));
  }
  return {size:data.length, data:btoa(result)};
}
const gerber = await bytes(await api.getGerberFile("board", false, "mm",
  {integerNumber:4, decimalNumber:6}, {metallicDrillingInformation:true,
    nonMetallicDrillingInformation:true, drillTable:false, flyingProbeTestingFile:true}));
const positions = await bytes(await api.getPickAndPlaceFile("positions.tsv","csv","mm"));
const bom = await bytes(await api.getBomFile("bom","csv"));
const ipc = await bytes(await api.getIpcD356AFile("board"));
return {gerber, positions, bom, ipc};
