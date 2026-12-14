#!/usr/bin/env python3
"""
Diff Parser - 将git diff转换为processedDiffs.json格式
支持标准的unified diff格式
"""

import json
import re
import sys
from pathlib import Path
from typing import List, Dict, Tuple


class DiffParser:
    """Git Diff解析器"""
    
    def __init__(self):
        self.file_header_pattern = re.compile(
            r'^diff --git a/(.*?) b/(.*?)$'
        )
        self.old_file_pattern = re.compile(r'^--- a/(.*)$')
        self.new_file_pattern = re.compile(r'^\+\+\+ b/(.*)$')
        self.hunk_header_pattern = re.compile(
            r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$'
        )
    
    def parse_diff(self, diff_text: str) -> Dict:
        """
        解析git diff文本
        
        Args:
            diff_text: git diff的原始文本
            
        Returns:
            格式化的diff对象
        """
        lines = diff_text.splitlines()
        files = []
        current_file = None
        
        i = 0
        while i < len(lines):
            line = lines[i]
            
            # 检测文件头
            file_match = self.file_header_pattern.match(line)
            if file_match:
                # 保存上一个文件
                if current_file and current_file['changes']:
                    files.append(current_file)
                
                # 开始新文件
                old_file = file_match.group(1)
                new_file = file_match.group(2)
                
                current_file = {
                    'oldFileName': old_file if old_file != '/dev/null' else None,
                    'newFileName': new_file if new_file != '/dev/null' else None,
                    'changes': []
                }
                i += 1
                continue
            
            # 检测--- +++ 行
            if line.startswith('---') or line.startswith('+++'):
                i += 1
                continue
            
            # 检测hunk头
            hunk_match = self.hunk_header_pattern.match(line)
            if hunk_match:
                # 解析hunk
                old_start = int(hunk_match.group(1))
                old_count = int(hunk_match.group(2) or 1)
                new_start = int(hunk_match.group(3))
                new_count = int(hunk_match.group(4) or 1)
                
                i += 1
                changes = self._parse_hunk(
                    lines[i:],
                    old_start,
                    new_start
                )
                
                if current_file:
                    current_file['changes'].extend(changes[0])
                    i += changes[1]
                continue
            
            i += 1
        
        # 保存最后一个文件
        if current_file and current_file['changes']:
            files.append(current_file)
        
        return {'files': files}
    
    def _parse_hunk(
        self,
        lines: List[str],
        old_start: int,
        new_start: int
    ) -> Tuple[List[Dict], int]:
        """
        解析一个hunk（代码块）
        
        Returns:
            (changes列表, 消耗的行数)
        """
        changes = []
        old_line = old_start
        new_line = new_start
        lines_consumed = 0
        
        for line in lines:
            # 遇到下一个diff或hunk头，停止
            if (line.startswith('diff ') or 
                line.startswith('@@') or
                line.startswith('---') or
                line.startswith('+++')):
                break
            
            lines_consumed += 1
            
            if line.startswith('+'):
                # 新增行
                changes.append({
                    'type': 'add',
                    'content': line[1:],  # 去掉+号
                    'line': new_line
                })
                new_line += 1
            
            elif line.startswith('-'):
                # 删除行
                changes.append({
                    'type': 'delete',
                    'content': line[1:],  # 去掉-号
                    'line': old_line
                })
                old_line += 1
            
            elif line.startswith(' '):
                # 未改变的行
                changes.append({
                    'type': 'noChange',
                    'content': line[1:],  # 去掉空格
                    'line': new_line
                })
                old_line += 1
                new_line += 1
            
            else:
                # 其他情况（如\ No newline at end of file）
                # 跳过不处理
                pass
        
        return changes, lines_consumed
    
    def parse_file_list(self, diff_text: str) -> List[str]:
        """
        从diff中提取变更的文件列表
        
        Returns:
            文件路径列表
        """
        files = set()
        
        for line in diff_text.splitlines():
            file_match = self.file_header_pattern.match(line)
            if file_match:
                new_file = file_match.group(2)
                if new_file != '/dev/null':
                    files.add(new_file)
        
        return sorted(files)


def main():
    """主函数"""
    if len(sys.argv) < 2:
        print("Usage: python diff-parser.py <diff-file> [output-file]")
        print("   or: git diff | python diff-parser.py -")
        sys.exit(1)
    
    # 读取diff内容
    input_file = sys.argv[1]
    
    if input_file == '-':
        # 从stdin读取
        diff_text = sys.stdin.read()
    else:
        # 从文件读取
        with open(input_file, 'r', encoding='utf-8') as f:
            diff_text = f.read()
    
    # 解析diff
    parser = DiffParser()
    result = parser.parse_diff(diff_text)
    
    # 输出JSON
    if len(sys.argv) >= 3:
        # 写入文件
        output_file = sys.argv[2]
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"✓ Parsed {len(result['files'])} files -> {output_file}")
    else:
        # 输出到stdout
        print(json.dumps(result, ensure_ascii=False, indent=2))
    
    # 也生成changed_files.txt
    if len(sys.argv) >= 3:
        output_dir = Path(output_file).parent
        changed_files = parser.parse_file_list(diff_text)
        
        changed_files_path = output_dir / 'changed_files.txt'
        with open(changed_files_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(changed_files))
        
        print(f"✓ Extracted {len(changed_files)} file paths -> {changed_files_path}")


if __name__ == '__main__':
    main()


# ============================================================
# 测试用例
# ============================================================

def test_parser():
    """测试解析器"""
    sample_diff = """diff --git a/src/utils/format.ts b/src/utils/format.ts
index 1234567..abcdefg 100644
--- a/src/utils/format.ts
+++ b/src/utils/format.ts
@@ -1,5 +1,7 @@
 export function formatDate(date: Date): string {
-  return date.toISOString();
+  if (!date) return '';
+  return date.toISOString().split('T')[0];
 }
 
+// TODO: Add more format functions
 export function formatNumber(num: number): string {
   return num.toLocaleString();
 }
diff --git a/src/components/Button.tsx b/src/components/Button.tsx
new file mode 100644
index 0000000..1234567
--- /dev/null
+++ b/src/components/Button.tsx
@@ -0,0 +1,5 @@
+export const Button = () => {
+  return (
+    <button>Click me</button>
+  );
+};
"""
    
    parser = DiffParser()
    result = parser.parse_diff(sample_diff)
    
    print("Test Results:")
    print(json.dumps(result, indent=2))
    
    # 验证
    assert len(result['files']) == 2
    assert result['files'][0]['newFileName'] == 'src/utils/format.ts'
    assert result['files'][1]['oldFileName'] is None  # 新文件
    
    print("\n✓ All tests passed!")


if __name__ == '__main__' and '--test' in sys.argv:
    test_parser()
