"""Insider Threat Risk Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re
SEVERITY_POINTS={"critical":20,"high":12,"medium":6,"low":2,"info":0}
SEVERITY_ORDER={"critical":0,"high":1,"medium":2,"low":3,"info":4}
RULES=[{'id': 'program-owner', 'title': 'No named insider-threat programme owner', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'program_owner_named', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Name an owner accountable for the insider programme.'}, {'id': 'insider-policy', 'title': 'No insider-threat / acceptable-use policy', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'insider_policy_published', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Publish a clear acceptable-use and monitoring policy.'}, {'id': 'legal-privacy-review', 'title': 'Monitoring not reviewed by legal/privacy', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'legal_privacy_reviewed', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Get legal/privacy review before monitoring staff.'}, {'id': 'risk-indicators', 'title': 'Insider risk indicators not defined', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'risk_indicators_defined', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Define behavioural/technical risk indicators.'}, {'id': 'anonymous-reporting', 'title': 'No anonymous reporting channel', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'anonymous_reporting_channel', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Provide a confidential reporting channel.'}, {'id': 'background-checks', 'title': 'No background checks for sensitive roles', 'severity': 'medium', 'category': 'hr', 'kind': 'eq', 'key': 'background_checks_done', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Screen sensitive roles proportionately and lawfully.'}, {'id': 'joiner-process', 'title': 'Joiner access process not controlled', 'severity': 'high', 'category': 'hr', 'kind': 'eq', 'key': 'joiner_process_controlled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Grant access only via approved joiner requests.'}, {'id': 'mover-process', 'title': 'Mover (role change) access not reviewed', 'severity': 'high', 'category': 'hr', 'kind': 'eq', 'key': 'mover_access_reviewed', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Remove old-role access when people move teams.'}, {'id': 'leaver-process', 'title': 'Leaver access removal not immediate', 'severity': 'critical', 'category': 'hr', 'kind': 'eq', 'key': 'exit_access_removal', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Disable all access on the leaving day, automatically.'}, {'id': 'contractor-offboarding', 'title': 'Contractor offboarding not controlled', 'severity': 'high', 'category': 'hr', 'kind': 'eq', 'key': 'contractor_offboarding_controlled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Expire contractor accounts by default.'}, {'id': 'manager-training', 'title': 'Managers not trained on warning signs', 'severity': 'medium', 'category': 'hr', 'kind': 'eq', 'key': 'manager_training_done', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Train managers to spot and report concerns early.'}, {'id': 'awareness-training', 'title': 'Staff awareness training not done', 'severity': 'medium', 'category': 'hr', 'kind': 'eq', 'key': 'awareness_training_done', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Train staff on data handling and reporting.'}, {'id': 'least-privilege', 'title': 'Least privilege not enforced', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'least_privilege_enforced', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Enforce least privilege, especially on crown jewels.'}, {'id': 'separation-duties', 'title': 'No separation of duties on critical actions', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'separation_of_duties', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Require two people for critical/destructive actions.'}, {'id': 'privileged-monitoring', 'title': 'Privileged sessions not monitored', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'privileged_sessions_monitored', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Record and review privileged sessions.'}, {'id': 'shared-accounts', 'title': 'Shared accounts still in use', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'no_shared_accounts', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Remove shared accounts; use named accounts + vault.'}, {'id': 'dormant-accounts', 'title': 'Dormant accounts not reviewed', 'severity': 'medium', 'category': 'access', 'kind': 'eq', 'key': 'dormant_accounts_reviewed', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Review and disable dormant accounts monthly.'}, {'id': 'access-recertification', 'title': 'Access recertification not done', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'access_recertification_done', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Recertify access to sensitive systems quarterly.'}, {'id': 'crown-jewels', 'title': 'Crown-jewel data not inventoried', 'severity': 'high', 'category': 'data', 'kind': 'eq', 'key': 'crown_jewels_inventoried', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Inventory the data an insider could hurt you with.'}, {'id': 'data-classification', 'title': 'Data classification not applied', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'data_classification_applied', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Classify data so controls follow sensitivity.'}, {'id': 'dlp-controls', 'title': 'No DLP / exfiltration controls', 'severity': 'high', 'category': 'data', 'kind': 'eq', 'key': 'dlp_controls_enabled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Block/alert on bulk exfiltration channels.'}, {'id': 'usb-control', 'title': 'USB/removable media not controlled', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'usb_media_controlled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Control USB storage on endpoints.'}, {'id': 'cloud-upload-monitoring', 'title': 'Personal cloud uploads not monitored', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'cloud_uploads_monitored', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Monitor uploads to personal cloud storage.'}, {'id': 'email-exfiltration', 'title': 'Email exfiltration not monitored', 'severity': 'medium', 'category': 'data', 'kind': 'eq', 'key': 'email_exfiltration_monitored', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Alert on sensitive data emailed outside.'}, {'id': 'printing-monitoring', 'title': 'Sensitive printing not monitored', 'severity': 'low', 'category': 'data', 'kind': 'eq', 'key': 'printing_monitored', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Log printing of classified documents.'}, {'id': 'ueba', 'title': 'No UEBA / behaviour analytics', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'ueba_enabled', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Use behaviour analytics for anomalous access.'}, {'id': 'bulk-download-alerts', 'title': 'No bulk-download alerts', 'severity': 'high', 'category': 'detection', 'kind': 'eq', 'key': 'bulk_download_alerts', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Alert on bulk downloads/exports.'}, {'id': 'after-hours-alerts', 'title': 'No after-hours access alerts', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'after_hours_alerts', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Alert on unusual-hours sensitive access.'}, {'id': 'vpn-log-correlation', 'title': 'VPN/remote logs not correlated', 'severity': 'medium', 'category': 'detection', 'kind': 'eq', 'key': 'vpn_logs_correlated', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Correlate VPN, badge and system logs.'}, {'id': 'badge-correlation', 'title': 'Physical access logs not correlated', 'severity': 'low', 'category': 'detection', 'kind': 'eq', 'key': 'badge_logs_correlated', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Correlate badge logs with logical access.'}, {'id': 'case-management', 'title': 'No insider case-management process', 'severity': 'high', 'category': 'response', 'kind': 'eq', 'key': 'case_management_process', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Run cases with HR/legal/security together.'}, {'id': 'forensic-readiness', 'title': 'Not forensically ready for insider cases', 'severity': 'medium', 'category': 'response', 'kind': 'eq', 'key': 'forensic_readiness', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Preserve evidence legally and repeatably.'}, {'id': 'hr-case-process', 'title': 'HR investigation process not defined', 'severity': 'medium', 'category': 'response', 'kind': 'eq', 'key': 'hr_case_process_defined', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Define a fair, documented HR process.'}, {'id': 'watchlist-process', 'title': 'No lawful watchlist/heightened-monitoring process', 'severity': 'low', 'category': 'response', 'kind': 'eq', 'key': 'watchlist_process_defined', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Define lawful, time-boxed heightened monitoring.'}, {'id': 'third-party-insider', 'title': 'Third-party insider risk not covered', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'third_party_insider_covered', 'values': ['no', 'false', '0'], 'good': 'yes', 'fix': 'Cover vendors/contractors in the programme.'}, {'id': 'leaver-removal-hours', 'title': 'Leaver access removal takes over 4 hours', 'severity': 'high', 'category': 'hr', 'kind': 'gt', 'key': 'leaver_removal_hours', 'values': ['4'], 'good': '1', 'fix': 'Automate leaver disablement to under an hour.'}, {'id': 'recertification-percent', 'title': 'Access recertification under 95%', 'severity': 'high', 'category': 'access', 'kind': 'lt', 'key': 'recertification_percent', 'values': ['95'], 'good': '99', 'fix': 'Drive recertification completion above 95%.'}, {'id': 'training-percent', 'title': 'Awareness training completion under 95%', 'severity': 'medium', 'category': 'hr', 'kind': 'lt', 'key': 'training_completion_percent', 'values': ['95'], 'good': '98', 'fix': 'Drive training completion above 95%.'}, {'id': 'privileged-recorded-percent', 'title': 'Privileged sessions recorded under 100%', 'severity': 'high', 'category': 'access', 'kind': 'lt', 'key': 'privileged_recorded_percent', 'values': ['100'], 'good': '100', 'fix': 'Record 100% of privileged sessions.'}, {'id': 'alert-triage-hours', 'title': 'Insider alert triage over 24 hours', 'severity': 'medium', 'category': 'detection', 'kind': 'gt', 'key': 'alert_triage_hours', 'values': ['24'], 'good': '8', 'fix': 'Triage insider alerts within one business day.'}, {'id': 'overdue-cases', 'title': 'Overdue insider cases open', 'severity': 'medium', 'category': 'response', 'kind': 'gt', 'key': 'overdue_cases', 'values': ['0'], 'good': '0', 'fix': 'Close or escalate overdue cases.'}, {'id': 'dormant-count', 'title': 'Dormant accounts present', 'severity': 'medium', 'category': 'access', 'kind': 'gt', 'key': 'dormant_accounts_count', 'values': ['0'], 'good': '0', 'fix': 'Disable dormant accounts.'}, {'id': 'shared-count', 'title': 'Shared accounts present (count)', 'severity': 'high', 'category': 'access', 'kind': 'gt', 'key': 'shared_accounts_count', 'values': ['0'], 'good': '0', 'fix': 'Remove every shared account.'}, {'id': 'usb-exceptions', 'title': 'Too many USB exceptions', 'severity': 'low', 'category': 'data', 'kind': 'gt', 'key': 'usb_exceptions_count', 'values': ['5'], 'good': '2', 'fix': 'Review and expire USB exceptions.'}, {'id': 'bulk-download-events', 'title': 'Unreviewed bulk-download events', 'severity': 'high', 'category': 'detection', 'kind': 'gt', 'key': 'unreviewed_bulk_downloads', 'values': ['0'], 'good': '0', 'fix': 'Review every bulk-download event.'}]

def norm_key(k):
    return re.sub(r"[^a-z0-9.]","",k.strip().lower().replace("_","-").replace("-","_")) if False else k.strip().lower().replace("-","_")
# canonical: lower-case, '-' -> '_', keep dots for dotted keys
def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-","_")

def redact(text):
    if not text: return ""
    out=str(text)
    out=re.sub(r"(?i)\b(password|passwd|privatekey|presharedkey|secret|cookie|token)\b\s*[=:]\s*\S+",r"\1=[REDACTED]",out)
    out=re.sub(r"[A-Za-z0-9+/]{40,}={0,2}","[REDACTED]",out)
    return " ".join(out.split())[:220]

def parse(text):
    """Return dict canon_key -> list of raw values (strings)."""
    data={}
    for raw in (text or "").splitlines():
        line=raw.strip()
        if not line or line.startswith(("#",";")): continue
        if line.startswith("[") and line.endswith("]"): continue
        line=line.split(" #",1)[0].split(" ;",1)[0].strip()
        if "=" in line:
            k,v=line.split("=",1)
        elif ":" in line and "://" not in line:
            k,v=line.split(":",1)
        else:
            parts=line.split(None,1)
            k=parts[0]; v=parts[1] if len(parts)>1 else ""
        k=canon(k); v=v.strip().strip(",")
        if k: data.setdefault(k,[]).append(v)
    return data

def _num(v):
    m=re.search(r"-?\d+(\.\d+)?",str(v).replace(",",""))
    return float(m.group()) if m else None

def _triggered(rule,data):
    vals=data.get(canon(rule["key"]),[])
    kind=rule["kind"]; targets=[str(t).lower() for t in rule["values"]]
    if kind=="missing": return not vals
    if kind=="missing_or_empty": return (not vals) or all(not v.strip() for v in vals)
    if kind=="present": return bool(vals)
    if kind=="duplicate": return len(vals)>1
    if not vals: return False
    low=[v.lower().strip().strip('"').strip("'") for v in vals]
    if kind=="eq": return any(v in targets for v in low)
    if kind=="contains": return any(t in v for v in low for t in targets)
    if kind=="notin_contains": return not any(t in v for v in low for t in targets)
    if kind in ("lt","gt"):
        lim=float(targets[0])
        for v in vals:
            n=_num(v)
            if n is None: continue
            if kind=="lt" and n<lim: return True
            if kind=="gt" and n>lim: return True
        return False
    return False

def audit_text(text,name="Audit"):
    text=text or ""
    data=parse(text)
    findings=[]
    for rule in RULES:
        if _triggered(rule,data):
            vals=data.get(canon(rule["key"]),[])
            ev=f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id":rule["id"],"title":rule["title"],
                "severity":rule["severity"],"category":rule["category"],
                "fix":rule["fix"],"evidence":redact(ev)})
    if not text.strip():
        findings.append({"id":"empty-input","title":"Empty input","severity":"info",
            "category":"input","fix":"Paste a config / answers to audit.","evidence":""})
    findings.sort(key=lambda f:(SEVERITY_ORDER[f["severity"]],f["id"]))
    score=max(0,100-sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"
    cats={}
    for rule in RULES: cats.setdefault(rule["category"],{"total":0,"failed":0})
    for rule in RULES: cats[rule["category"]]["total"]+=1
    for f in findings:
        if f["category"] in cats: cats[f["category"]]["failed"]+=1
    for c in cats.values():
        c["score"]=round(100*(c["total"]-c["failed"])/c["total"]) if c["total"] else 100
    return {"name":name or "Audit","score":score,"grade":grade,
             "findings":findings,"categories":cats,
             "summary":{"keys_found":len(data),"rules_checked":len(RULES),
                         "findings":len(findings)}}
