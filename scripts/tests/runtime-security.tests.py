#!/usr/bin/env python3
"""Metadata bounds and diagnostic privacy using temporary profiles and loopback MCP."""
import importlib.util
import json
import os
from pathlib import Path
import shlex
import socket
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load('kit_fixture', Path(__file__).with_name('kit-lifecycle.tests.py'))
manager = load('macos_metadata', REPO / 'scripts/portal-macos.py') if os.name != 'nt' else None


@unittest.skipIf(os.name == 'nt', 'Unix metadata helper; native Windows coverage is in windows-private-state.tests.ps1')
class MetadataTests(unittest.TestCase):
    def test_metadata_rejects_oversize_links_special_files_and_concurrent_growth(self):
        with tempfile.TemporaryDirectory(prefix='portal-metadata-review-') as tmp:
            root = Path(tmp)
            path = root / '.portal-name'
            path.write_bytes(b'x' * manager.METADATA_LIMIT)
            self.assertEqual(len(manager.saved(root, path.name)), manager.METADATA_LIMIT)
            path.write_bytes(b'x' * (manager.METADATA_LIMIT + 1))
            with self.assertRaises(ValueError):
                manager.saved(root, path.name)
            # The bytes may grow after fstat. Even a stale small size cannot
            # authorize an unbounded read of the opened object.
            with patch.object(manager.os, 'fstat', return_value=SimpleNamespace(st_mode=stat.S_IFREG, st_size=1)):
                with self.assertRaises(ValueError):
                    manager.metadata_bytes(path)
            link = root / 'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                manager.metadata_bytes(link)
            fifo = root / 'fifo'
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                manager.metadata_bytes(fifo)
            path.write_text('正常配置', encoding='utf-8')
            self.assertEqual(manager.saved(root, path.name), '正常配置')


class PublicDiagnosticsTests(fixture.KitLifecycleTests):
    expose_host_details = False

    def test_host_details_are_private_by_default(self):
        status = self.value('portal_status')
        self.assertFalse(status['capabilities']['host_details_visible'])
        self.assertIsNone(status['portal']['pid'])
        self.assertIsNone(status['portal']['executable'])
        for name in ('path', 'workspace', 'kits_directory', 'user_directory', 'custom_tools_config'):
            self.assertIsNone(status['config'][name])
        self.assertNotIn(str(self.root), json.dumps(status))
        self.assertTrue(status['portal']['build_id'])

    def test_rejected_auth_urls_are_never_returned_by_setup_or_status(self):
        directory = self.install()
        path = directory / 'manifest.json'
        manifest = json.loads(path.read_text())
        for url in ('http://example.test/login', 'javascript:alert(1)'):
            manifest['provision']['auth'] = {'required': False, 'methods': [
                {'id': 'login', 'provider': 'kit', 'url': url}]}
            path.write_text(json.dumps(manifest))
            self.value('portal_kits_reload')
            setup = self.value('portal_kits_setup', {'kit': 'sample'})
            self.assertEqual(setup['auth']['methods'][0]['status'], 'invalid')
            self.assertIsNone(setup['auth']['methods'][0]['url'])
            self.assertNotIn(url, json.dumps(self.value('portal_kits_status')))
            self.assertNotIn(url, json.dumps(setup))


class ShellEnvironmentTests(fixture.KitLifecycleTests):
    tools_enabled = True

    def setUp(self):
        self.unknown = 'UNLISTED_' + uuid.uuid4().hex
        sdk = Path(tempfile.gettempdir()) / 'SDK 测试'
        self.runtime_env = {
            self.unknown: 'fixture', 'Fireworks_Api_Key': 'fixture', 'FIREWORKS_API_KEY': 'fixture',
            'PORTAL_MCP_TOKEN': uuid.uuid4().hex, 'HEART_PORTAL_TEST_MARKER': 'fixture',
            'SSH_AUTH_SOCK': 'fixture', 'NODE_OPTIONS': '--trace-warnings', 'PYTHONPATH': 'fixture',
            'GIT_SSH_COMMAND': 'fixture', 'NPM_TOKEN': 'fixture', 'XAUTHORITY': 'fixture',
            'PIP_TRUSTED_HOST': 'fixture.invalid',
            'HTTP_PROXY': 'http://user:fixture@proxy.invalid:8080', 'ALL_PROXY': 'https://proxy.invalid/private',
            'HTTPS_PROXY': 'http://proxy.invalid:8080',
            'NO_PROXY': 'localhost 127.0.0.1,bad:fixture@proxy.invalid,.example.org,<local>',
            'JAVA_HOME': str(sdk), 'SSL_CERT_FILE': str(sdk / 'ca.pem'), 'PYTHONNOUSERSITE': '1',
            'USER': 'fixture-user', 'TZ': 'UTC',
        }
        self.build_env = {
            'GIT_AUTHOR_NAME': 'Fixture Author', 'GIT_AUTHOR_EMAIL': 'author@example.invalid',
            'GIT_COMMITTER_NAME': 'Fixture Committer', 'GIT_COMMITTER_EMAIL': 'commit@example.invalid',
            'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1',
            'CMAKE_GENERATOR': 'fixture', 'CMAKE_GENERATOR_PLATFORM': 'fixture-platform',
            'CMAKE_GENERATOR_TOOLSET': 'fixture-toolset', 'GRADLE_USER_HOME': str(sdk / 'gradle'),
            'MAVEN_HOME': str(sdk / 'maven'), 'NVM_DIR': str(sdk / 'node'),
            'PYENV_ROOT': str(sdk / 'python'), 'VCPKG_ROOT': str(sdk / 'vcpkg'),
            'GOPRIVATE': '*.example.invalid,internal.invalid/team',
            'PIP_CONFIG_FILE': os.devnull, 'PIP_NO_INDEX': '1', 'PIP_INDEX_URL': 'https://pypi.invalid/simple/',
            'PIP_EXTRA_INDEX_URL': 'https://one.invalid/simple https://two.invalid/simple',
            'NPM_CONFIG_REGISTRY': 'https://npm.invalid/repository/group/',
            'PNPM_CONFIG_REGISTRY': 'https://pnpm.invalid:8443/',
        }
        if os.name == 'nt':
            self.build_env.update(VCToolsVersion='fixture', ALLUSERSPROFILE=str(sdk / 'shared'))
        wheels = tempfile.TemporaryDirectory(prefix='portal-wheels-')
        self.addCleanup(wheels.cleanup)
        directory = Path(wheels.name).resolve()
        # pip splits PIP_FIND_LINKS on whitespace, even within a path.
        if len(str(directory).split()) == 1:
            second = directory / '离线包'
            second.mkdir()
            self.build_env['PIP_FIND_LINKS'] = f'{directory} {second}'
        self.runtime_env.update(self.build_env)
        super().setUp()

    def test_host_shell_filters_parent_without_changing_service_auth(self):
        # Report names only, even if a developer's environment contains real credentials.
        blocked = [self.unknown, 'Fireworks_Api_Key', 'FIREWORKS_API_KEY', 'PORTAL_MCP_TOKEN',
                   'HEART_PORTAL_TEST_MARKER', 'HEART_PORTAL_SUPERVISED', 'SSH_AUTH_SOCK',
                   'GIT_SSH_COMMAND', 'NPM_TOKEN', 'XAUTHORITY', 'PIP_TRUSTED_HOST',
                   'NODE_OPTIONS', 'PYTHONPATH', 'HTTP_PROXY', 'ALL_PROXY']
        expected = {name: self.runtime_env[name] for name in
                    ('JAVA_HOME', 'SSL_CERT_FILE', 'PYTHONNOUSERSITE', 'USER', 'TZ', 'HTTPS_PROXY')}
        expected.update(self.build_env)
        expected['NO_PROXY'] = 'localhost 127.0.0.1,.example.org,<local>'
        expected['HOME'] = str(self.root / 'home')
        (self.root / 'check.py').write_text(f"""
import os
print(','.join(name for name in {blocked!r} if name in os.environ) or 'clean')
print(','.join(name for name, value in {expected!r}.items() if os.getenv(name) != value) or 'preserved')
""", encoding='utf-8')
        commands = {'default': shlex.quote(sys.executable)}
        if os.name == 'nt':
            commands = {'default': f'"{sys.executable}"', 'powershell': "& '" + sys.executable.replace("'", "''") + "'"}
        for shell, python in commands.items():
            for background in (False, True):
                with self.subTest(shell=shell, background=background):
                    args = dict(command=python + ' -I check.py', shell=shell, background=background, workdir=str(self.root))
                    if background:
                        session = self.value('portal_exec', args)['session_id']
                        def finished():
                            log = self.value('portal_process', dict(action='log', session_id=session))
                            return log if log['status']['kind'] == 'exited' else None
                        log = self.until(finished)
                        self.assertEqual(log['status']['code'], 0)
                        output = log['output']
                    else:
                        result = self.call('portal_exec', args)
                        self.assertFalse(result.get('isError'))
                        output = result['content'][0]['text']
                    self.assertEqual(output.strip().splitlines(), ['clean', 'preserved'])

        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as client, client.makefile('rb') as reader:
            client.sendall(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
            self.assertEqual(json.loads(reader.readline())['error']['code'], -32001)
        self.assertEqual(self.value('portal_status')['authorization']['permission_mode'], 'FullAccess')


class PrivateRegistryTests(fixture.KitLifecycleTests):
    tools_enabled = True

    def setUp(self):
        self.runtime_env = {
            'NPM_CONFIG_REGISTRY': 'https://user:fixture@npm.invalid/',
            'PNPM_CONFIG_REGISTRY': 'https://pnpm.invalid/path?token=fixture',
            'PIP_INDEX_URL': 'https://fixture@pip.invalid/simple',
            'PIP_EXTRA_INDEX_URL': 'https://one.invalid/ https://two.invalid/#fixture',
            'PIP_CONFIG_FILE': str(Path(__file__).resolve()),
            'PIP_FIND_LINKS': f'{Path(tempfile.gettempdir()).resolve()} https://fixture@repo.invalid/',
        }
        with patch.dict(os.environ, PIP_NO_INDEX='yes'):
            super().setUp()

    def test_private_registry_credentials_are_not_forwarded(self):
        names = list(self.runtime_env)
        (self.root / 'check.py').write_text(
            f"import os\nprint(','.join(k for k in {names!r} if k in os.environ) or 'clean')\n", encoding='utf-8')
        python = f'"{sys.executable}"' if os.name == 'nt' else shlex.quote(sys.executable)
        result = self.call('portal_exec', dict(command=python + ' -I check.py', workdir=str(self.root)))
        self.assertEqual(result.get('exit_code'), 0)
        self.assertEqual(result['content'][0]['text'].strip(), 'clean')


class StandalonePermissionsTests(fixture.KitLifecycleTests):
    tools_enabled = True

    def test_standalone_defaults_to_full_access_without_client_registration(self):
        authorization = self.value('portal_status')['authorization']
        self.assertEqual(authorization['permission_mode'], 'FullAccess')
        self.assertEqual(authorization['command_backend'], 'host')
        self.assertEqual(authorization['custom_mcp_startup'], 'automatic')
        self.assertFalse(authorization['os_sandbox'])
        outside = self.root / 'outside.txt'
        for tool, arguments in [
            ('portal_file_write', {'path': str(outside), 'content': 'standalone-marker'}),
            ('portal_file_edit', {'path': str(outside), 'old_text': 'standalone', 'new_text': 'edited'}),
        ]:
            result = self.call(tool, arguments)
            self.assertFalse(result.get('isError'), result)
        self.assertEqual(outside.read_text(), 'edited-marker')
        self.assertIn('edited-marker', json.dumps(self.call('portal_file_read', {'path': str(outside)})))
        self.assertIn('edited-marker', json.dumps(self.call('portal_search', {'path': str(outside), 'pattern': 'marker'})))
        result = self.call('portal_exec', {'command': 'echo host-marker > shell.txt', 'workdir': str(self.root)})
        self.assertFalse(result.get('isError'), result)
        self.assertEqual((self.root / 'shell.txt').read_text().strip(), 'host-marker')


if __name__ == '__main__':
    suite = unittest.TestSuite(cls(name) for cls in (MetadataTests, PublicDiagnosticsTests, ShellEnvironmentTests, PrivateRegistryTests, StandalonePermissionsTests)
                               for name in cls.__dict__ if name.startswith('test_'))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
