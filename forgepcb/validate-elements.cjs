// 逐条检验本次写入的器件、图形和属性。库占位与默认工艺元数据交给全文校验。
const fs = require("node:fs");
const {validateFormat, validateOuter} = require(process.argv[2]);
const types = new Set(["META", "CANVAS", "COMPONENT", "ATTR", "LINE", "VIA", "POLY",
                       "WIRE", "PRIMITIVE", "PREFERENCE", "TEXT", "STRING"]);
let checked = 0;
for (const file of process.argv.slice(3)) {
  let domain;
  const lines = fs.readFileSync(file, "utf8").replace(/^\uFEFF/,"").split(/\r?\n/);
  for (const [index,line] of lines.entries()) {
    if (!line && index === lines.length-1) continue;
    try {
      const pos = line.indexOf("||");
      if (pos <= 0 || (!line.endsWith("|") && index !== lines.length-1)) throw Error("记录分隔符缺失");
      const head = JSON.parse(line.slice(0, pos));
      const body = line.endsWith("|") ? line.slice(pos+2,-1) : line.slice(pos+2);
      const data = body ? JSON.parse(body) : null;
      if (!line.endsWith("|") && (!data || typeof data !== "object")) throw Error("末条记录不完整");
      if (head.type === "DOCHEAD") {
        domain = data.docType;
        continue;
      }
      if (!["SCH_PAGE", "PCB", "DEVICE"].includes(domain) || !types.has(head.type)) continue;
      if (!body) continue;
      for (const result of [validateOuter(head), validateFormat(head.type, data, domain)]) {
        if (!result.valid) throw Error(domain+" "+head.type+" "+JSON.stringify(result.errors.slice(0, 2)));
      }
      checked++;
    } catch (error) {
      console.error(require("node:path").basename(file)+":"+(index+1)+" "+error.message);
      process.exit(1);
    }
  }
}
if (!checked) throw Error("没有可校验的图元");
console.log(JSON.stringify({checked}));
