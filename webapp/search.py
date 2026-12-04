from __future__ import annotations

import json
import re
import sys


def find_matches(entries: list[dict], expression: str, match_case: bool) -> dict:
    pattern = re.compile(expression, 0 if match_case else re.IGNORECASE)
    groups, total = [], 0
    for entry in entries:
        matches = []
        for number, line in enumerate(entry["content"].splitlines(), 1):
            for found in pattern.finditer(line):
                if found.start() == found.end():
                    continue
                start = max(0, found.start() - 70)
                end = min(len(line), start + 240)
                matches.append({"line": number, "column": found.start() + 1,
                                "length": found.end() - found.start(), "preview": line[start:end],
                                "preview_column": found.start() - start,
                                "preview_length": min(found.end(), end) - found.start()})
                total += 1
                if total >= 1000:
                    break
            if total >= 1000:
                break
        if matches:
            groups.append({key: entry[key] for key in ("kind", "category", "path", "display_path")})
            groups[-1]["matches"] = matches
        if total >= 1000:
            break
    return {"files": groups, "total_matches": total, "truncated": total >= 1000}


if __name__ == "__main__":
    request = json.loads(sys.stdin.read())
    result = find_matches(request["entries"], request["expression"], request["match_case"])
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
