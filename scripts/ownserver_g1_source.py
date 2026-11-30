"""Python mirror of install_tests.rs G1 substring/order assertions, no compiler."""


OPERANDS = [
    '"preflight".into()', '"admit".into()', 'binary.clone()',
    'package.manifest.server_sha256.clone()', 'package.manifest.arch.clone()',
    'advertise.to_string()', 'checked.bundle_digest.clone()',
]
BRANCH = 'if let Some(checked) = &checked_update {'


def gate_span(source):
    start = source.index(BRANCH, source.index('async fn drive('))
    end = source.index('\n    }', start) + len('\n    }')
    return start, end


def check(source):
    # Deliberately mirrors the current Rust assertions exactly. A Rust change
    # must update this mirror and its coupling test, not silently relax G1.
    body = source.split('async fn drive(', 1)[1].split('\nfn plan_decision(', 1)[0]
    start = body.index(BRANCH)
    tail = body[start:]
    gate = tail[:tail.index('\n    }')]
    assert 'session.upload(&binary, "0700", &package.server)' in gate, 'upload'
    rpc = gate.index('run_remote(')
    for operand in OPERANDS:
        assert operand in gate[rpc:], 'gate input'
    call = start + rpc
    assert body.index('update_precheck::prepare(') < start, 'H check'
    assert call < body.index('if plan != Plan::Reuse && !facts.nft'), 'firewall stage'
    assert call < body.index('package_guard::prepare('), 'package reservation'


def mutants(source):
    start, end = gate_span(source)
    gate = source[start:end]
    removed = source[:start] + source[end:]
    prepare = removed.index('package_guard::prepare(', removed.index('async fn drive('))
    after_prepare = removed.index('.await?;', prepare) + len('.await?;')
    moved = removed[:after_prepare] + '\n    ' + gate + removed[after_prepare:]
    return {'removed': removed, 'after-package-prepare': moved}
