import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / '.github/workflows'
KEYS = frozenset('''
    GITHUB_TOKEN branches cancel-in-progress concurrency contents env fetch-depth group if jobs name on
    permissions persist-credentials pull-requests pull_request push run runs-on steps timeout-minutes
    python-version uses verify with workflow_dispatch
'''.split())
LINE = re.compile(r'((?:  )*)(- )?([A-Za-z_-]+):(?: (.+))?')
PIN = re.compile(r'[\w.-]+/[\w.-]+(?:/[\w.-]+)*@[0-9a-f]{40} # v\d+\.\d+\.\d+')
ITEM = r'(?:[a-z][a-z-]*|"[a-z][a-z-]*")'
VALUE = re.compile(rf"\[{ITEM}(?:, {ITEM})*\]|[A-Za-z0-9$](?:[\w ./|!=&${{}}()-]|'\w+')*(?<! )")


def pinned_actions(raw):
    text = raw.decode('utf-8')
    if not re.fullmatch(r'[\x20-\x7e\n]+\n', text):
        raise ValueError('only printable ASCII and LF line endings are allowed, ending with a newline')
    pins, mappings = [], []
    for number, line in enumerate(text[:-1].split('\n'), 1):
        match = LINE.fullmatch(line)
        if not match or match[3] not in KEYS:
            raise ValueError(f'line {number}: not a reviewed "key: value" line')
        indent, dash, key, value = match.groups()
        column = len(indent) + len(dash or '')
        while mappings and mappings[-1][0] > (len(indent) if dash else column):
            mappings.pop()
        if not mappings or mappings[-1][0] < column:
            mappings.append((column, set()))
        seen = mappings[-1][1]
        if key in seen:
            raise ValueError(f'line {number}: duplicate key')
        seen.add(key)
        if key == 'uses':
            if not PIN.fullmatch(value or ''):
                raise ValueError(f'line {number}: use owner/action@<40-hex commit> # vX.Y.Z')
            pins.append(value)
        elif value is not None and not VALUE.fullmatch(value):
            raise ValueError(f'line {number}: not a reviewed single-line value')
    return pins


PINNED = 'actions/checkout@' + 'a' * 40 + ' # v5.1.0'
STEP = f'      - uses: {PINNED}\n'
OPTIONS = '        with:\n          fetch-depth: 0\n'
BASE = 'on:\n  push:\n    branches: ["main"]\njobs:\n  verify:\n    steps:\n' + STEP + OPTIONS
MUTABLE = 'actions/checkout@v5'
BRANCH = 'actions/checkout@main'

BAD_STEPS = {
    'tag': f'      - uses: {MUTABLE}\n',
    'branch': f'      - uses: {BRANCH}\n',
    'no ref': '      - uses: actions/checkout\n',
    'short commit': '      - uses: actions/checkout@' + 'a' * 39 + ' # v5.1.0\n',
    'long commit': '      - uses: actions/checkout@' + 'a' * 41 + ' # v5.1.0\n',
    'uppercase commit': '      - uses: actions/checkout@' + 'A' * 40 + ' # v5.1.0\n',
    'missing version comment': '      - uses: actions/checkout@' + 'a' * 40 + '\n',
    'local action': '      - uses: ./action\n',
    'docker action': '      - uses: docker://alpine:3\n',
    'expression': '      - uses: ${{ github.ref }}\n',
    'single-quoted value': f"      - uses: '{MUTABLE}'\n",
    'double-quoted value': f'      - uses: "{MUTABLE}"\n',
    'double-quoted key': f'      - "uses": {MUTABLE}\n',
    'single-quoted key': f"      - 'uses': {MUTABLE}\n",
    'escaped key': f'      - "\\x75ses": {MUTABLE}\n',
    'unicode-escaped key': f'      - "\\u0075ses": {MUTABLE}\n',
    'uppercase key': f'      - USES: {MUTABLE}\n',
    'uppercase key with a pin': f'      - USES: {PINNED}\n',
    'mixed-case key': f'      - Uses: {PINNED}\n',
    'space before colon': f'      - uses : {MUTABLE}\n',
    'extra space after dash': f'      -  uses: {MUTABLE}\n',
    'dash on its own line': f'      -\n        uses: {MUTABLE}\n',
    'nested dash': f'      - - uses: {MUTABLE}\n',
    'flow mapping': f'      - {{uses: {MUTABLE}}}\n',
    'multi-line flow mapping': f'      - {{\n        uses: {PINNED}\n        }}\n',
    'flow mapping as a value': f'      - with: {{uses: {MUTABLE}}}\n',
    'flow mapping in a sequence': f'      - with: [{{uses: {MUTABLE}}}]\n',
    'unclosed flow sequence': f'      - name: [a,\n        uses: {PINNED}\n',
    'unclosed double quote': f'      - name: "a\n        uses: {PINNED}\n',
    'unclosed single quote': f"      - name: 'a\n        uses: {PINNED}\n",
    'unclosed quote inside a value': "      - name: a 'b\n",
    'multi-line double quote': f'      - name: "a\n        uses: {PINNED}\n        run: b"\n        uses: {MUTABLE}\n',
    'multi-line single quote': f"      - name: 'a\n        uses: {PINNED}\n        run: b'\n        uses: {MUTABLE}\n",
    'duplicate uses': f'      - uses: {PINNED}\n        uses: {PINNED}\n',
    'duplicate uses after options': STEP + OPTIONS + f'        uses: {PINNED}\n',
    'folded uses': f'      - uses: >-\n          {MUTABLE}\n',
    'literal uses': f'      - uses: |\n          {MUTABLE}\n',
    'multi-line plain uses': f'      - uses:\n          {MUTABLE}\n',
    'continued pin': STEP + '          more\n',
    'block scalar': f'      - run: |\n          uses: {PINNED}\n',
    'anchor': f'      - uses: &pin {PINNED}\n',
    'anchored step': f'      - &step\n        uses: {PINNED}\n',
    'alias': '      - uses: *pin\n',
    'aliased step': '      - *step\n',
    'merge key': '      - <<: *step\n',
    'explicit key': f'      - ? uses\n        : {MUTABLE}\n',
    'tagged value': f'      - uses: !!str {PINNED}\n',
    'tagged key': f'      - !!str uses: {PINNED}\n',
    'tab indent': f'      - name: a\n\t\tuses: {PINNED}\n',
    'tab after colon': f'      - uses:\t{PINNED}\n',
    'odd indent': f'      - name: a\n       uses: {PINNED}\n',
    'trailing space': f'      - uses: {PINNED} \n',
    'document marker': '---\n' + STEP,
    'directive': '%YAML 1.2\n' + STEP,
    'CRLF': STEP.replace('\n', '\r\n'),
    'CR': f'      - name: a\r        uses: {MUTABLE}\n',
    'CR hidden after a pin': f'      - uses: {PINNED}\r        uses: {MUTABLE}\n',
    'NUL': '      - name: a\0\n',
    'next line character': f'      - name: a\x85        uses: {MUTABLE}\n',
    'line separator': f'      - name: a         uses: {MUTABLE}\n',
    'lookalike letter': f'      - uѕes: {MUTABLE}\n',
    'unreviewed key': '      - container: alpine\n',
}


class WorkflowPins(unittest.TestCase):
    def test_every_workflow_action_is_pinned_to_a_commit(self):
        workflows = sorted(WORKFLOWS.glob('*.y*ml'))
        self.assertIn('verify.yml', [path.name for path in workflows])
        for path in workflows:
            with self.subTest(workflow=path.name):
                self.assertTrue(pinned_actions(path.read_bytes()))

    def test_accepts_pins_in_separate_steps(self):
        self.assertEqual(pinned_actions(BASE.encode()), [PINNED])
        self.assertEqual(pinned_actions((BASE + STEP + OPTIONS).encode()), [PINNED, PINNED])

    def test_rejects_everything_outside_the_reviewed_subset(self):
        for name, step in BAD_STEPS.items():
            with self.subTest(name), self.assertRaises(ValueError):
                pinned_actions(BASE.replace(STEP + OPTIONS, step).encode())

    def test_rejects_bad_file_boundaries(self):
        for name, raw in {'empty': b'', 'no final newline': BASE.encode()[:-1],
                          'byte order mark': b'\xef\xbb\xbf' + BASE.encode(),
                          'invalid UTF-8': BASE.encode() + b'\xff\n',
                          'UTF-16': BASE.encode('utf-16')}.items():
            with self.subTest(name), self.assertRaises(ValueError):
                pinned_actions(raw)


if __name__ == '__main__':
    unittest.main()
