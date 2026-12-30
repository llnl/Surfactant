# Copyright 2025 Lawrence Livermore National Security, LLC
# See the top-level LICENSE file for details.
#
# SPDX-License-Identifier: MIT
import pytest

from surfactant.filetypeid.id_magic import identify_file_type


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (b"\xb9\xfa\xf1\x0e", ["EFIFAT"]),
        (b"\x01\xdf", ["XCOFF32"]),
        (b"\x01\xef", ["XCOFF64"]),  # AIX 4.3
        (b"\x01\xf7", ["XCOFF64"]),  # AIX 5.1 and later
        (b"\x83\x01", ["ECOFF"]),
        (b"\x88\x01", ["ECOFF"]),
        (b"\x8f\x01", ["ECOFF"]),
    ],
)
def test_identify_file_type_binary_headers(tmp_path, header, expected):
    sample_file = tmp_path / "sample.bin"
    sample_file.write_bytes(header + b"\x00" * 16)

    assert identify_file_type(str(sample_file)) == expected
