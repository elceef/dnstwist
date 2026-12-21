import importlib.util
import pathlib
import sys
import types

import pytest

SRC = pathlib.Path(__file__).resolve().parents[1] / 'dnstwist.py'


class FakeOptions:
	def __init__(self):
		self.args = []
		self.page_load_strategy = 'normal'

	def add_argument(self, arg):
		self.args.append(arg)

	def add_experimental_option(self, *args):
		pass


class FakeDriver:
	def __init__(self, options=None):
		self.options = options

	def set_page_load_timeout(self, timeout):
		pass

	def execute_cdp_cmd(self, *args):
		pass

	def execute_script(self, script):
		return 'UA'

	def get(self, url):
		pass

	def get_screenshot_as_png(self):
		return b''


def load_dnstwist(monkeypatch, strategy=None):
	if strategy is None:
		monkeypatch.delenv('WEBDRIVER_PAGELOAD_STRATEGY', raising=False)
	else:
		monkeypatch.setenv('WEBDRIVER_PAGELOAD_STRATEGY', strategy)
	spec = importlib.util.spec_from_file_location('dnstwist_under_test', SRC)
	module = importlib.util.module_from_spec(spec)
	sys.modules[spec.name] = module
	spec.loader.exec_module(module)
	module.webdriver = types.SimpleNamespace(ChromeOptions=FakeOptions, Chrome=FakeDriver)
	module.HeadlessBrowser.__del__ = lambda self: None
	return module


@pytest.mark.parametrize('env,expected', [
	(None, 'normal'),
	('eager', 'eager'),
	('none', 'none'),
	('bogus', 'normal'),
])
def test_page_load_strategy(monkeypatch, env, expected):
	module = load_dnstwist(monkeypatch, env)
	browser = module.HeadlessBrowser()
	assert browser.driver.options.page_load_strategy == expected
