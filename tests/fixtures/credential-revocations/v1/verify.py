"""Offline credential corpus semantics; no authentication/current-state proof."""
import base64
import json
from pathlib import Path
import re

MAX_TIME = 9223372036
FIELDS = {'service_id', 'scope', 'epoch', 'full', 'gap', 'base_cursor', 'cursor', 'observed_at', 'valid_until', 'entries'}
NUMBERS = {'base_cursor', 'cursor', 'observed_at', 'valid_until'}
ID = r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}'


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


def lexical(raw):
    depth = 0
    for token in re.finditer(r'"(?:[^"\\]|\\.)*"|[{}\[\]]', raw):
        value = token.group()
        if value in ('{', '['):
            depth += 1
            if depth > 32:
                raise ValueError('depth')
        elif value in ('}', ']'):
            depth -= 1
        elif json.loads(value) in NUMBERS:
            tail = raw[token.end():].lstrip()
            if tail.startswith(':'):
                literal = re.match(r'"(?:[^"\\]|\\.)*"', tail[1:].lstrip())
                if literal is None or re.fullmatch(r'"(?:0|[1-9][0-9]{0,19})"', literal.group()) is None:
                    raise ValueError('noncanonical integer')


def validate(raw):
    if not 0 < len(raw.encode('utf-8')) <= 65536:
        raise ValueError('body')
    lexical(raw)
    d = json.loads(raw, object_pairs_hook=unique,
                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError('constant')))
    if not isinstance(d, dict) or set(d) != FIELDS:
        raise ValueError('fields')
    if not isinstance(d['service_id'], str) or not re.fullmatch(ID, d['service_id']) or d['scope'] != 'credential':
        raise ValueError('recipient/scope')
    if not isinstance(d['epoch'], str) or not re.fullmatch('[0-9a-f]{64}', d['epoch']) or d['epoch'] == '0'*64:
        raise ValueError('epoch')
    if type(d['full']) is not bool or type(d['gap']) is not bool or not isinstance(d['entries'], list) or len(d['entries']) > 4096:
        raise ValueError('flags/entries')
    base, cursor, observed, until = [integer(d[k]) for k in ('base_cursor', 'cursor', 'observed_at', 'valid_until')]
    if not 0 < observed <= MAX_TIME or until > MAX_TIME:
        raise ValueError('time')
    if d['gap']:
        if d['full'] or d['entries'] or until != observed:
            raise ValueError('gap')
    elif not observed < until <= observed+5 or d['full'] and base != 0 or not d['full'] and (cursor < base or cursor == base and d['entries']):
        raise ValueError('lease/cursor')
    seen = set()
    for e in d['entries']:
        if not isinstance(e, dict) or set(e) != {'kind', 'service_id', 'value'} or not isinstance(e['service_id'], str) or not re.fullmatch(ID, e['service_id']) or not isinstance(e['value'], str):
            raise ValueError('entry')
        kind, value = e['kind'], e['value']
        if kind == 'service':
            good = value == ''
        elif kind == 'spki_sha256':
            good = re.fullmatch('[0-9a-f]{64}', value)
        elif kind == 'certificate_serial':
            good = re.fullmatch('[1-9a-f][0-9a-f]{0,255}', value)
        elif kind == 'grant_id':
            good = re.fullmatch('[A-Za-z0-9_-]{22,128}', value)
            if good:
                decoded = base64.urlsafe_b64decode(value+'='*((-len(value)) % 4))
                good = len(decoded) >= 16 and base64.urlsafe_b64encode(decoded).rstrip(b'=').decode() == value
        elif kind == 'hmac_key_id':
            good = re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', value)
        else:
            good = False
        if not good:
            raise ValueError('credential target')
        key = (kind, e['service_id'], value)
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
        raise ValueError('accepted negative '+case['name'])
    print('PASS: filtered credential revocation fixtures (semantics only)')


if __name__ == '__main__':
    main()
