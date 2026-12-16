// 逐条检验本次写入的器件、图形和属性。库占位与默认工艺元数据交给全文校验。
const fs = require("node:fs");
const {validateFormat, validateOuter} = require(process.argv[2]);
const types = new Set(["META", "CANVAS", "COMPONENT", "ATTR", "LINE", "VIA", "POLY",
                       "WIRE", "PRIMITIVE", "PREFERENCE", "TEXT", "STRING"]);
let checked = 0;
for (const file of process.argv.slice(3)) {
  let domain;
  for (const line of fs.readFileSync(file, "utf8").trim().split(/\r?\n/)) {
    const pos = line.indexOf("||");
    const head = JSON.parse(line.slice(0, pos));
    if (head.type === "DOCHEAD") {
      domain = JSON.parse(line.slice(pos+2, -1)).docType;
      continue;
    }
    if (!["SCH_PAGE", "PCB", "DEVICE"].includes(domain) || !types.has(head.type)) continue;
    const body = line.slice(pos+2, -1);
    if (!body) continue;
    for (const result of [validateOuter(head), validateFormat(head.type, JSON.parse(body), domain)]) {
      if (!result.valid) throw Error(domain+" "+head.type+" "+JSON.stringify(result.errors.slice(0, 2)));
    }
    checked++;
  }
}
if (!checked) throw Error("没有可校验的图元");
console.log(JSON.stringify({checked}));
