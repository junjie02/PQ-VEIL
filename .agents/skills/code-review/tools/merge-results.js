#!/usr/bin/env node
// 合并所有子任务的 review 结果到 review-output/review.json
// 每条 issue 携带 file 字段，按文件聚合

const fs = require('fs');

const dir = 'review-output';
if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

const results = {};
const files = fs.readdirSync(dir).filter(f => f.endsWith('_result.json'));

files.forEach(file => {
  try {
    const data = JSON.parse(fs.readFileSync(dir + '/' + file, 'utf8'));
    if (!Array.isArray(data) || data.length === 0) return;
    for (const issue of data) {
      // Each issue must have a "file" field (set by the subtask)
      const key = issue.file || file.replace(/_result\.json$/, '');
      if (!results[key]) results[key] = [];
      results[key].push(issue);
    }
  } catch (e) {
    console.warn('Skip', file, e.message);
  }
});

fs.writeFileSync(dir + '/review.json', JSON.stringify(results, null, 2));
console.log(Object.keys(results).length + ' files with issues written to ' + dir + '/review.json');
