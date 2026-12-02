"""Offline semantic corpus check; authenticating the source is a separate step."""
import json
from pathlib import Path
import re

MAX_TIME = 9223372036


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def integer(value):
    if not isinstance(value, str) or not re.fullmatch(r'0|[1-9][0-9]{0,19}', value) or int(value) > 2**64-1:
        raise ValueError('uint64')
    return int(value)


def text(value, limit):
    if not isinstance(value, str) or not 0 < len(value.encode('utf-8')) <= limit or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise ValueError('text')


def validate(raw):
    if not 0 < len(raw.encode('utf-8')) <= 65536:
        raise ValueError('body bound')
    # Escaped decimal digits are disallowed by U64 even though json.loads accepts them.
    if re.search(r'"(?:base_cursor|cursor|observed_at|valid_until|expires_at)"\s*:\s*"[^"\n]*\\', raw):
        raise ValueError('noncanonical integer')
    d = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(d, dict) or set(d) != {'service_id', 'scope', 'epoch', 'full', 'gap', 'base_cursor', 'cursor', 'observed_at', 'valid_until', 'entries'}:
        raise ValueError('response fields')
    if not isinstance(d['service_id'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', d['service_id']) or d['scope'] != 'user':
        raise ValueError('recipient/scope')
    if not isinstance(d['epoch'], str) or not re.fullmatch('[0-9a-f]{64}', d['epoch']) or d['epoch'] == '0'*64:
        raise ValueError('epoch')
    if type(d['full']) is not bool or type(d['gap']) is not bool or not isinstance(d['entries'], list) or len(d['entries']) > 4096:
        raise ValueError('flags/entries')
    base, cursor, observed, until = [integer(d[k]) for k in ('base_cursor', 'cursor', 'observed_at', 'valid_until')]
    if not 0 < observed <= MAX_TIME or until > MAX_TIME:
        raise ValueError('timestamp')
    if d['gap']:
        if d['full'] or d['entries'] or until != observed:
            raise ValueError('gap')
    else:
        if not observed < until <= observed + 30:
            raise ValueError('lease')
        if d['full'] and base != 0 or not d['full'] and (cursor < base or cursor == base and d['entries']):
            raise ValueError('cursor')
    seen = set()
    for e in d['entries']:
        if not isinstance(e, dict) or set(e) != {'kind', 'issuer', 'value', 'expires_at'} or e['kind'] not in ('sid', 'jti', 'issuer_key'):
            raise ValueError('entry')
        text(e['issuer'], 2048)
        text(e['value'], 256)
        if not observed < integer(e['expires_at']) <= MAX_TIME:
            raise ValueError('expiry')
        key = (e['kind'], e['issuer'], e['value'])
        if key in seen:
            raise ValueError('duplicate entry')
        seen.add(key)
    return d


def main():
    fixtures = json.loads(Path(__file__).with_name('responses.json').read_text(encoding='utf-8'))
    for response in fixtures['positive']:
        validate(json.dumps(response, ensure_ascii=False))
    for case in fixtures['negative']:
        try:
            validate(case['json'])
        except (ValueError, TypeError, UnicodeError):
            continue
        raise ValueError('accepted negative ' + case['name'])
    print('PASS: filtered user revocation fixtures (semantics only)')


if __name__ == '__main__':
    main()
