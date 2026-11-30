"""Fail-closed audit of dpkg-shlibdeps -v resolution (reference mode only).

The installed resolver still calculates every dependency/symbol floor. Its C-
locale trace must prove that all payloads used only the expected reference files
and symbols metadata. Unknown trace dialects refuse rather than guess success.
Warnings remain in stderr and are subject to the unchanged fatal-warning gate.
"""
import re
import sys


PREFIX = 'dpkg-shlibdeps: debug: '


def audited_output(stdout, context, installed):
    scanned, found, symbols, output = set(), set(), set(), []
    libraries, metadata = context['libraries'], context['symbols']
    for line in stdout.splitlines(keepends=True):
        if not line.startswith(PREFIX):
            output.append(line)
            continue
        detail = line[len(PREFIX):].rstrip('\n')
        scan = re.fullmatch(r'>> Scanning (.+) \(for Depends field\)', detail)
        library = re.fullmatch(r'Library (\S+) found in (.+)', detail)
        symbol_file = re.fullmatch(r'Using symbols file (.+) for (\S+)', detail)
        unmapped = re.fullmatch(r'No associated package found for (.+)', detail)
        if scan:
            if scan[1] not in installed:
                raise ValueError('dpkg-shlibdeps scanned an unexpected payload')
            scanned.add(scan[1])
        elif library:
            name, path = library.groups()
            if name not in context['needed'] or libraries.get(name) != path:
                raise ValueError('dpkg-shlibdeps library is outside dependency reference: ' + name)
            found.add(name)
        elif symbol_file:
            path, name = symbol_file.groups()
            if name not in context['needed'] or metadata.get(name) != path:
                raise ValueError('dpkg-shlibdeps symbols are outside dependency reference: ' + name)
            symbols.add(name)
        elif unmapped:
            if unmapped[1] not in libraries.values():
                raise ValueError('dpkg-shlibdeps queried a library outside dependency reference')
        else:
            raise ValueError('unrecognized dpkg-shlibdeps reference resolution trace')
    if scanned != set(installed) or found != context['needed'] or symbols != context['needed']:
        raise ValueError('incomplete dpkg-shlibdeps reference resolution trace')
    print('DEB reference resolution verified: ' + str(len(scanned)) + ' payload(s), ' +
          str(len(found)) + ' reference library path(s)', file=sys.stderr)
    return ''.join(output)
