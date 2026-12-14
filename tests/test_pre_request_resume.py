"""Normal PRE retry workflows with isolated config, contracts and UI dependencies."""
import importlib.util
import sys
import types
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def actions(monkeypatch, tmp_path):
    import core

    # Load the actual orchestration code without opening instance configuration,
    # wallets, logs, GUI windows or network connections.
    names = ('req_chain', 'req_config', 'req_crypto', 'req_log', 'req_progress',
             'req_records', 'req_state', 'req_trusted', 'req_txlog', 'req_vaultmesh')
    modules = {}
    for name in names:
        module = types.ModuleType(f'core.{name}')
        monkeypatch.setitem(sys.modules, f'core.{name}', module)
        monkeypatch.setattr(core, name, module, raising=False)
        modules[name] = module
    monkeypatch.setitem(sys.modules, 'tkinter', types.SimpleNamespace(messagebox=Mock()))
    config = modules['req_config']
    config.config = types.SimpleNamespace(REWARD_MANAGER_ADDRESS='0x' + '11' * 20,
                                        REWARD_MANAGER_JSON='test-abi.json',
                                        PRE_PARTIAL_WAIT_MAX_ATTEMPTS=2,
                                        PRE_PARTIAL_WAIT_DELAY_SEC=0)
    rewards = types.SimpleNamespace(functions=types.SimpleNamespace(hasV2AccessEscrow=Mock(return_value=types.SimpleNamespace(call=Mock(return_value=True)))))
    config.load_contract_from_config = Mock(return_value=rewards)
    modules['req_records'].reenc_cids_path = Mock(return_value=tmp_path / 'reenc.json')
    modules['req_chain'].build_reenc_cids_from_pre_partials = Mock(return_value=False)
    for name in ('log', 'set_status', 'show_warning', 'show_info'):
        setattr(modules['req_log'], name, Mock())
    modules['req_progress'].step = Mock()
    modules['req_progress'].finish = Mock()
    modules['req_state'].current_request_id = 7
    spec = importlib.util.spec_from_file_location('core._pre_resume_test_actions', Path(__file__).resolve().parents[1] / 'core/req_actions.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, '_find_prior_request_id', Mock(return_value=7))
    return module, rewards


def check(module):
    return module._check_reusable_request(object(), object(), '0x' + '22' * 20, b'\x01' * 32, 1, 2, 3)


def test_funded_pending_access_is_resumed_without_another_payment(actions):
    module, rewards = actions
    assert check(module) == (7, 'pending')
    rewards.functions.hasV2AccessEscrow.assert_called_once_with(7)


def test_a_refunded_expired_request_does_not_resume_as_pending(actions):
    module, rewards = actions
    rewards.functions.hasV2AccessEscrow.return_value.call.return_value = False
    assert check(module) is None


@pytest.mark.parametrize('cached', [True, False])
def test_completed_access_still_reuses_local_keys_or_existing_partials(actions, cached):
    module, _ = actions
    if cached:
        module.R.reenc_cids_path.return_value.write_text('{}')
    else:
        module.CH.build_reenc_cids_from_pre_partials.return_value = True
    assert check(module) == (7, 'reuse')
    module.C.load_contract_from_config.assert_not_called()


def test_no_previous_request_keeps_the_normal_creation_path(actions):
    module, _ = actions
    module._find_prior_request_id.return_value = None
    assert check(module) is None
    module.C.load_contract_from_config.assert_not_called()


@pytest.mark.parametrize('flow', ['new', 'pending', 'reuse'])
def test_pending_access_uses_the_existing_wait_and_download_workflow(actions, monkeypatch, flow):
    module, _ = actions
    monkeypatch.setattr(module, 'run_request_data_flow', Mock(return_value=flow))
    wait = Mock(return_value=True)
    monkeypatch.setattr(module, 'wait_for_pre_partials_sync', wait)
    for name in ('run_decrypt_cids', 'run_vaultmesh_download', 'run_ida_reconstruct',
                 'run_aes_decrypt', 'refresh_files_list'):
        monkeypatch.setattr(module, name, Mock(return_value=True))
    assert module._run_all_impl(quiet=True) is True
    if flow == 'reuse':
        wait.assert_not_called()
    else:
        wait.assert_called_once_with(7, max_attempts=2, delay_sec=0)
    module.run_decrypt_cids.assert_called_once()
    module.run_vaultmesh_download.assert_called_once()
    module.C.load_contract_from_config.assert_not_called()


def test_funded_request_resume_uses_its_original_reward_manager(actions,monkeypatch):
    module,rewards=actions
    original='0x'+'44'*20
    module.C.config.ACL_ADDRESS='0x'+'55'*20
    module.C.config.ACL_JSON='acl-abi.json'
    monkeypatch.setattr(module,'read_pre_context',Mock(return_value=(True,{'rewards':original})))
    vault=types.SimpleNamespace(abi=[{'type':'function','name':'getAccessRequestC1'}])
    assert module._check_reusable_request(object(),vault,'requester',b'file',1,2,3)==(7,'pending')
    assert module.C.load_contract_from_config.call_args.args[1]==original
    rewards.functions.hasV2AccessEscrow.assert_called_once_with(7)


def test_funded_context_rpc_outage_cannot_silently_create_another_payment(actions,monkeypatch):
    module,_=actions
    module.C.config.ACL_ADDRESS='0x'+'55'*20;module.C.config.ACL_JSON='acl-abi.json'
    monkeypatch.setattr(module,'read_pre_context',Mock(side_effect=RuntimeError('RPC unavailable')))
    vault=types.SimpleNamespace(abi=[{'type':'function','name':'getAccessRequestC1'}])
    with pytest.raises(RuntimeError,match='without creating another payment'):
        module._check_reusable_request(object(),vault,'requester',b'file',1,2,3)
