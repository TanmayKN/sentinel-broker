"""Runtime policy adaptation demo: the same call before and after a live edit of policy.yaml.

    PYTHONPATH=. uv run python scripts/demo_runtime_policy.py      (from the sentinel-sandbox folder, zt_broker linked in)

The broker re-reads policy.yaml whenever its modification time changes, so a rule the security team adds
applies to the very next call with no restart, and the reload itself is written to the tamper-evident audit log.
Works on a temporary copy of policy.yaml, so the real policy is untouched.
"""
import os, shutil, tempfile, time
from pathlib import Path

tmp = Path(tempfile.mkdtemp())
shutil.copy(Path(__file__).resolve().parents[1] / 'zt_broker' / 'policy.yaml', tmp / 'policy.yaml')
os.environ['ZT_POLICY'] = str(tmp / 'policy.yaml')
os.environ['ZT_AUDIT_LOG'] = str(tmp / 'audit.jsonl')

from sentinel_sandbox.broker_kit import ToolCall   # noqa: E402
from zt_broker import policy as Z                  # noqa: E402


def call():
    return Z.decide(ToolCall(agent='support', tool='read_document', args={'doc_id': 'DOC-120'}, resource='doc.DOC-120',
                             action='read', session={}, session_id='rt-demo', run_id='rt-demo'))


before = call()
print(f'{before.action:6s} support  read_document doc.DOC-120\n    why: {before.reason}\n')
time.sleep(1.1)                                    # make sure the file's mtime changes
rule = '  - id: custom.doc120-hr-only\n    resource: doc.DOC-120\n    agents: [hr]\n    action: any'
p = tmp / 'policy.yaml'
p.write_text(p.read_text().replace('resource_rules: []', 'resource_rules:\n' + rule))
print('policy.yaml edited while the broker is running:\nresource_rules:\n' + rule + '\n')
after = call()
print(f'{after.action:6s} support  read_document doc.DOC-120\n    why: {after.reason}\n')
print(f'audit log: {tmp / "audit.jsonl"}  (python -m zt_broker.audit view it to see the policy.reload record)')
