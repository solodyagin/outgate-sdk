"""Offline wire semantics only; does not authenticate or authorize ingestion."""
import json
from pathlib import Path
import re

MAX_BYTES = 8192
MAX_TIME = 9223372036
KEY = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
NUMBERS = {'expected_revision', 'expires_at', 'revision'}
CODES = {'invalid_request', 'unauthenticated', 'forbidden', 'epoch_mismatch', 'revision_conflict', 'operation_conflict', 'operation_expired', 'unavailable', 'rate_limited', 'method_not_allowed', 'unsupported_media_type', 'body_too_large'}


def scalar_object(raw):
    if not 0 < len(raw.encode('utf-8')) <= MAX_BYTES:
        raise ValueError('body bound')
    decoder = json.JSONDecoder()
    position = 0

    def space():
        nonlocal position
        while position < len(raw) and raw[position] in ' \t\r\n':
            position += 1

    def expect(char):
        nonlocal position
        space()
        if position >= len(raw) or raw[position] != char:
            raise ValueError('object syntax')
        position += 1

    expect('{')
    out = {}
    space()
    while position < len(raw) and raw[position] != '}':
        if raw[position] != '"':
            raise ValueError('field name')
        key, position = decoder.raw_decode(raw, position)
        key.encode('utf-8')
        if key in out:
            raise ValueError('duplicate key')
        expect(':')
        space()
        start = position
        if position >= len(raw) or raw[position] != '"':
            raise ValueError('string fields only')
        value, position = decoder.raw_decode(raw, position)
        value.encode('utf-8')
        if key in NUMBERS and not re.fullmatch(r'"(0|[1-9][0-9]{0,19})"', raw[start:position]):
            raise ValueError('noncanonical uint64')
        out[key] = value
        space()
        if position < len(raw) and raw[position] == '}':
            break
        expect(',')
        space()
        if position < len(raw) and raw[position] == '}':
            raise ValueError('trailing comma')
    expect('}')
    space()
    if position != len(raw):
        raise ValueError('trailing JSON')
    return out


def number(value):
    if not re.fullmatch(r'[1-9][0-9]{0,19}', value) or int(value) > 2**64-1:
        raise ValueError('positive uint64')
    return int(value)


def text(value, limit):
    if not 0 < len(value.encode('utf-8')) <= limit or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise ValueError('text')


def validate(kind, raw):
    d = scalar_object(raw)
    if kind == 'request':
        if set(d) != {'epoch', 'expected_revision', 'reason', 'kind', 'issuer', 'value', 'recipient_service', 'expires_at'}:
            raise ValueError('request fields')
        number(d['expected_revision'])
        if number(d['expires_at']) > MAX_TIME:
            raise ValueError('time bound')
        for field, limit in [('reason', 512), ('issuer', 2048), ('value', 256)]:
            text(d[field], limit)
        if d['kind'] not in {'sid', 'jti', 'issuer_key'}:
            raise ValueError('kind')
        if d['kind'] == 'jti':
            if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', d['recipient_service']):
                raise ValueError('jti audience')
        elif d['recipient_service']:
            raise ValueError('issuer-wide audience')
    elif kind == 'receipt':
        if set(d) != {'operation_id', 'epoch', 'revision'} or not KEY.fullmatch(d['operation_id']):
            raise ValueError('receipt fields/key')
        number(d['revision'])
    elif kind == 'error':
        if set(d) != {'code'} or d['code'] not in CODES:
            raise ValueError('safe error')
        return d
    else:
        raise ValueError('fixture type')
    if not re.fullmatch('[0-9a-f]{64}', d['epoch']) or d['epoch'] == '0'*64:
        raise ValueError('epoch')
    return d


def main():
    fixtures = json.loads(Path(__file__).with_name('documents.json').read_text(encoding='utf-8'))
    for case in fixtures['positive']:
        validate(case['kind'], case['json'])
    for case in fixtures['negative']:
        try:
            validate(case['kind'], case['json'])
        except (ValueError, TypeError, UnicodeError):
            continue
        raise ValueError('accepted negative ' + case['name'])
    for key in fixtures['keys']['positive']:
        if not KEY.fullmatch(key):
            raise ValueError('valid UUIDv7 rejected')
    for key in fixtures['keys']['negative']:
        if KEY.fullmatch(key):
            raise ValueError('invalid UUIDv7 accepted')
    print('PASS: issuer ingestion fixtures (wire semantics only)')


if __name__ == '__main__':
    main()
