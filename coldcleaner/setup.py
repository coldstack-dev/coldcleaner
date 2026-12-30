import json
import math
import os
from pathlib import Path
import shutil
import tempfile
import tomllib

from . import regular_file, rules


def value(item):
    if isinstance(item, dict):
        return '{ ' + ', '.join(f'{json.dumps(key)} = {value(entry)}' for key, entry in item.items()) + ' }'
    if isinstance(item, list):
        return '[' + ', '.join(value(entry) for entry in item) + ']'
    return json.dumps(item, ensure_ascii=False)


def ask(prompt, choices):
    answer = input(prompt).strip()
    if answer and answer not in choices:
        raise ValueError(f'expected {", ".join(choices)} or blank')
    return answer


def configure(path, yes=False):
    path = Path(path)
    original = regular_file.read(path, rules.MAX_RULES_BYTES)
    rules.load(path)
    if yes:
        print('Current settings retained; cleanup still requires reclaim --apply.')
        return
    data = tomllib.loads(original.decode())
    print('Blank answers retain current settings. No cleanup runs during init.')
    mode = ask('1. Cleanup mode [preview/approve/auto]: ', ('preview', 'approve', 'auto'))
    if mode:
        data['live'] = [] if mode == 'preview' else [tier for tier in rules.TIERS if tier != 'rebuild']
        data['approval'] = list(rules.APPROVAL_TIERS) if mode == 'approve' else []
    for number, key, label in ((2, 'archive_before_delete', 'Archive before deleting'),
                               (3, 'backup_copy_check', 'Verify backup copy')):
        answer = ask(f'{number}. {label} [on/off]: ', ('on', 'off'))
        if answer:
            data[key] = answer
    vault = input('4. Notes vault [off / absolute preservation receipts path]: ').strip()
    if vault:
        data['notes_vault'] = 'off' if vault == 'off' else 'on'
        if vault != 'off':
            data['memory_store'] = vault
    print('Age-only entries are POSIX archive entries with age_days. Off removes them; 30, 60 or 90 sets their age. '
          'Other archive entries are unchanged.')
    age = ask('5. Age-only cleanup [off/30/60/90]: ', ('off', '30', '60', '90'))
    if age:
        for host in data['hosts'].values():
            aged = [entry for entry in host.get('archive', []) if isinstance(entry, dict) and 'age_days' in entry]
            if age != 'off':
                for entry in aged:
                    entry['age_days'] = int(age)
            elif aged:
                host['archive'] = [entry for entry in host['archive'] if entry not in aged]
    wait = input('6. Wait period in days, replacing per-tier and per-entry waits [blank keeps the current setting]: ').strip()
    if wait:
        days = float(wait)
        if not math.isfinite(days) or days < 0:
            raise ValueError('wait period must be a non-negative finite number')
        data['wait_period_days'] = days
    if data == tomllib.loads(original.decode()):
        print('Current settings retained.')
        return
    text = '\n'.join(f'{json.dumps(key)} = {value(item)}' for key, item in data.items() if key != 'hosts') + '\n'
    for name, host in data['hosts'].items():
        text += f'\n[hosts.{json.dumps(name)}]\n'
        text += '\n'.join(f'{json.dumps(key)} = {value(item)}' for key, item in host.items()) + '\n'
    candidate = None
    backup = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + '.', suffix='.new', delete=False) as stream:
            candidate = Path(stream.name)
            stream.write(text.encode())
        rules.load(candidate)
        shutil.copymode(path, candidate)
        if path.read_bytes() != original:
            raise ValueError('rules changed during init; refusing to overwrite')
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + '.', suffix='.bak', delete=False) as stream:
            backup = Path(stream.name)
            stream.write(original)
        os.replace(candidate, path)
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)
    print(f'Saved {path}; original backed up to {backup}.')
