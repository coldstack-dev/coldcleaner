import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from coldcleaner import cli, hosts, protect, reclaim, reclaim_probe as probe, rules
from tests import test_local_proof_rebuild as fixtures


class PresetTests(fixtures.Fixture):
    cache = fixtures.RebuildTests.cache
    idle = fixtures.RebuildTests.idle

    def test_discovery_uses_installed_roots_and_skips_aliases_and_agent_state(self):
        names = ('.t3/worktrees/app/task', '.codex/worktrees/abc/repo', '.claude/worktrees/demo',
                 'projects/repo/.claude/worktrees/task', '.cursor/worktrees/repo/b',
                 '.local/share/opencode/worktree/repo/branch', '.gemini/antigravity/scratch/project')
        repo, _ = self.repo()
        for index, name in enumerate((*names, '.claude/projects/session', 'notes/unrelated', 'untrusted/target')):
            work = self.root / name
            work.parent.mkdir(parents=True, exist_ok=True)
            self.git(repo, 'worktree', 'add', '-b', f'w{index}', str(work))
        (self.root / '.opencode').mkdir()
        (self.root / '.opencode/worktrees').symlink_to(self.root / 'untrusted')
        discovery = probe.discover([], presets=True)
        self.assertEqual(discovery['paths'], sorted(str(self.root / name) for name in names))
        self.assertEqual(discovery['clones'], [])
        self.assertFalse(discovery['errors'])
        self.assertTrue(all(probe.agent_path(item) for item in discovery['paths']))
        self.assertEqual(probe.discover([])['paths'], [])

    def invoke(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        self.protection.paths = []
        with (contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
              patch.object(cli.disk, 'measure', return_value=cli.disk.Usage(100, 10, 10.0)),
              patch.object(protect, 'collect', return_value=self.protection),
              patch.object(hosts, 'controller', side_effect=AssertionError('no network')),
              patch.object(reclaim.Reclaimer, 'unlisted', side_effect=AssertionError('no home scan'))):
            code = cli.main(['reclaim', '--json', *args])
        return code, json.loads(output.getvalue())

    def test_no_config_preview_is_local_offline_and_does_not_create_policy(self):
        repo, _ = self.repo()
        self.checkout = self.root / '.t3/worktrees/app/feature'
        self.checkout.parent.mkdir(parents=True)
        self.git(repo, 'worktree', 'add', '-b', 'feature', str(self.checkout))
        artifact = self.cache()
        self.idle()
        missing = self.root / 'config/rules.toml'
        with patch.object(rules, 'DEFAULT_PATH', missing):
            code, result = self.invoke()
        self.assertEqual(code, 0, result)
        self.assertEqual([entry['name'] for entry in result['hosts']], ['local'])
        items = json.loads(Path(result['plan']).read_text())['items']
        self.assertEqual([(item['path'], item['tier'], item['approval']) for item in items],
                         [(str(artifact), 'dehydrate', True)])
        self.assertFalse(missing.exists())
        self.assertTrue((artifact / 'pkg/index.js').exists())
        self.assertFalse((self.root / 'nas').exists())

    def test_explicit_preview_ignores_fleet_config_and_refuses_conflicting_options(self):
        code, result = self.invoke('--agents')
        self.assertEqual(code, 0, result)
        self.assertEqual([entry['name'] for entry in result['hosts']], ['local'])
        for args in (('--host', 'test'), ('--rules', str(self.root / 'missing')), ('--apply',), ('--local',)):
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke('--agents', *args)[0], 0)

    def test_windows_agent_preview_refuses_before_discovery_and_names_the_supported_path(self):
        with patch.object(cli, 'os', SimpleNamespace(name='nt', path=cli.os.path)), \
                patch.object(rules, 'agent_preview') as preview, patch.object(reclaim, 'probe') as probe_call:
            code, result = self.invoke('--agents')
        self.assertEqual((code, result['status']), (1, 'refused'))
        for word in ('Windows', 'powershell', '--agents', 'dehydrate', 'cold-archive'):
            self.assertIn(word, result['reason'])
        preview.assert_not_called()
        probe_call.assert_not_called()

    def test_windows_host_cannot_opt_in_to_agent_tiers_in_a_mixed_fleet(self):
        source = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        source += '\n[hosts.desktop]\nkind = "powershell"\nssh = "desktop.example.invalid"\n'
        source = source.replace('agent_presets = false', 'agent_presets = true')
        source = source.replace('approval = []', 'approval = ["dehydrate", "cold-archive"]')
        opted = source.replace('agent_worktree_hosts = []', 'agent_worktree_hosts = ["local"]')
        config = rules.parse(opted.encode())
        desktop = hosts.HOSTS['desktop']
        for tier in ('dehydrate', 'cold-archive'):
            self.assertFalse(rules.agent_tier(config, desktop, tier))
            self.assertTrue(rules.agent_tier(config, hosts.HOSTS['local'], tier))
        with self.assertRaisesRegex(ValueError, 'POSIX host.*desktop'):
            rules.parse(source.replace('agent_worktree_hosts = []', 'agent_worktree_hosts = ["desktop"]').encode())

    def test_ssh_fleet_reports_agent_tier_limits_and_keeps_ordinary_discovery(self):
        selected = [hosts.Host('server', 'posix', 'server.example.invalid'),
                    hosts.Host('desktop', 'powershell', 'desktop.example.invalid')]
        self.config.update(agent_worktree_hosts=['server'], agent_presets=True,
                           approval=['dehydrate', 'cold-archive'], live=[])
        self.config['hosts'].update({host.name: dict(roots=['~/projects'], archive=[]) for host in selected})
        self.protection.paths = []
        output = io.StringIO()
        with (patch.object(cli.disk, 'measure', return_value=cli.disk.Usage(100, 10, 10)),
              patch.object(protect, 'collect', return_value=self.protection),
              patch.object(reclaim.Reclaimer, 'dehydrate', side_effect=AssertionError('local only')),
              patch.object(reclaim.Reclaimer, 'archives') as archives, patch.object(reclaim.Reclaimer, 'unlisted'),
              patch.object(reclaim, 'probe', return_value=dict(paths=[], clones=[], errors=[], notes=[])) as discover,
              contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO())):
            code = cli.run(self.config, selected, as_json=True)
        self.assertEqual(code, 0, output.getvalue())
        self.assertEqual(archives.call_count, 2)
        self.assertEqual([(call.args[0].kind, call.kwargs['presets']) for call in discover.call_args_list
                          if call.args[1] == 'discover'], [('posix', True), ('powershell', False)])
        server, desktop = json.loads(output.getvalue())['hosts']
        self.assertIn('local preview', ' '.join(server['notes']))
        self.assertIn('Windows uses ordinary rules only', ' '.join(desktop['notes']))

    def test_missing_process_access_reports_bytes_without_a_plan_item(self):
        repo, _ = self.repo()
        self.checkout = self.root / '.codex/worktrees/abc/project'
        self.checkout.parent.mkdir(parents=True)
        self.git(repo, 'worktree', 'add', '-b', 'task', str(self.checkout))
        artifact = self.cache()
        self.idle()
        with patch.object(probe, 'references', side_effect=ValueError(probe.NEEDS_SUDO)):
            code, result = self.invoke('--agents')
        self.assertEqual(code, 0, result)
        local, = result['hosts']
        self.assertEqual(local['would_free_bytes'], 0)
        self.assertEqual(json.loads(Path(result['plan']).read_text())['items'], [])
        item, = local['actions']
        self.assertEqual((item['path'], item['action']), (str(artifact), 'report only'))
        self.assertGreater(item['bytes'], 0)
        self.assertIn('process inventory', item['reason'])

    def test_invalid_config_never_silently_falls_back(self):
        invalid = self.root / 'rules.toml'
        invalid.write_text('invalid')
        with patch.object(rules, 'DEFAULT_PATH', invalid):
            self.assertNotEqual(self.invoke()[0], 0)
        self.assertNotEqual(self.invoke('--rules', str(self.root / 'missing'))[0], 0)

    def test_unavailable_implicit_preview_identifies_the_missing_rules_file(self):
        missing = self.root / 'config/rules.toml'
        with patch.object(rules, 'DEFAULT_PATH', missing):
            code, result = self.invoke('--local')
        self.assertNotEqual(code, 0)
        self.assertIn(str(missing), result['reason'])
        self.assertIn('rules file missing', result['reason'])
        self.assertNotIn('--agents', result['reason'])

    def test_opt_in_is_a_posix_boolean_and_defaults_off(self):
        path = self.root / 'example.toml'
        source = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        path.write_text(source)
        self.assertFalse(rules.load(path)['agent_presets'])
        for value in ('"yes"', '1', 'true'):
            path.write_text(source.replace('agent_presets = false', 'agent_presets = ' + value))
            with self.assertRaisesRegex(ValueError, 'agent_presets'):
                rules.load(path)

    def test_a_dehydrate_preview_cannot_displace_live_rebuilds(self):
        source = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        conflict = (source.replace('live = []', 'live = ["rebuild"]')
                    .replace('approval = []', 'approval = ["dehydrate"]')
                    .replace('agent_worktree_hosts = []', 'agent_worktree_hosts = ["local"]'))
        with self.assertRaisesRegex(ValueError, 'dehydrate or rebuild'):
            rules.parse(conflict.encode())
