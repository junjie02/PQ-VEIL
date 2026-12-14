#!/usr/bin/env node
const { exec } = require('child_process');
const cmd = [
  'QUERY_CONTENT=$(cat /tmp/warp_docktile_2026-03-08_14-21-29.log);',
  // 为zulu-next cli添加--summary，使其和subagent的输出保持一致
  'zulu-next run',
  '  --ptoken="${ZULU_PTOKEN}"',
  '  --max="${MODEL}"',
  '  --query="打印env命令的结果"',
].join(' ');
exec(cmd, {
      shell: '/bin/bash',
      maxBuffer: 50 * 1024 * 1024,
      timeout: 30 * 60 * 1000,
      encoding: 'utf-8',
}, (err, result) => {
  if (err) {
    console.error(err);
  }
  else {
    console.log(result);
  }
});