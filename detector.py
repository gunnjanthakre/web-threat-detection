SQLI_PATTERNS = {
    "Authentication Bypass": {"keywords": ["' or", "or '1'='1", "or 1=1", "' or '1", "1' or '1'='1"], "severity": "CRITICAL"},
    "Comment Injection":     {"keywords": ["--", ";--", "admin'--", "#", "/*"],                         "severity": "HIGH"},
    "UNION Attack":          {"keywords": ["union select", "union all select"],                         "severity": "CRITICAL"},
    "DDL Injection":         {"keywords": ["'; drop", "drop table", "truncate table", "delete from"],   "severity": "CRITICAL"},
    "Data Extraction":       {"keywords": ["select *", "select username", "select password", "information_schema"], "severity": "HIGH"},
    "Blind Injection":       {"keywords": ["1=1", "1=2", "sleep(", "waitfor delay"],                   "severity": "MEDIUM"},
}

def detect(payload):
    lower = payload.lower().strip()
    for attack_type, info in SQLI_PATTERNS.items():
        for kw in info["keywords"]:
            if kw in lower:
                return True, attack_type, kw, info["severity"]
    return False, None, None, None