"""Точные отличия Python 3.14 от Linux-эталона Python 3.12 для корпуса P34."""

_USAGE = b"""usage: verify-split-deb-package-set.py [-h] --arch {amd64,arm64,armhf}
                                       [--version VERSION]
                                       [--release-manifest RELEASE_MANIFEST]
                                       [--source-sha SOURCE_SHA]
                                       [--server-deb SERVER_DEB]
                                       [--client-deb CLIENT_DEB]
                                       directory
"""
_PREFIX = b"split DEB set REFUSED: "
_JSON_ERRORS = {
    b"Illegal trailing comma before end of object: line 1 column 7 (char 6)":
        b"Expecting property name enclosed in double quotes: line 1 column 8 (char 7)",
    b"Illegal trailing comma before end of array: line 1 column 3 (char 2)":
        b"Expecting value: line 1 column 4 (char 3)",
}


def linux_reference(result, arguments):
    """Сохраняет полное сравнение; переводит только четыре точных старых ответа."""
    code, stdout, stderr = result
    if stdout:
        return result
    negative_argument = arguments[1:] in (
        ["--arch", "amd64", "--source-sha", "-1e3"],
        ["--arch", "amd64", "--source-sha", "-1."],
    )
    if (negative_argument and code == 1 and
            stderr == _PREFIX + b"--source-sha requires --release-manifest\n"):
        return (2, b"", _USAGE +
                b"verify-split-deb-package-set.py: error: argument --source-sha: expected one argument\n")
    if code == 1:
        for newer, linux in _JSON_ERRORS.items():
            if stderr == _PREFIX + newer + b"\n":
                return (1, b"", _PREFIX + linux + b"\n")
    return result
