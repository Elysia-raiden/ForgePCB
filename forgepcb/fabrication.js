// 仅从已打开的 PCB 获取本地文件，不调用云端分析或下单接口。
const boards = await pcbsOf();
if (boards.length !== 1) throw Error("要求单板");
const editor = eda.dmt_EditorControl;
const id = await editor.openDocument(boards[0].uuid);
if (!id || !await editor.activateDocument(id) || !await editor.waitForDocumentReady(id)) {
  throw Error("未就绪，取消导出");
}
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
