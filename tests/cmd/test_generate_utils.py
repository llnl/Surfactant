# Copyright 2025 Lawrence Livermore National Security, LLC
# See the top-level LICENSE file for details.
#
# SPDX-License-Identifier: MIT
import json

from surfactant.cmd.internal.generate_utils import SpecimenContextParamType


def test_specimen_context_param_type_converts_prefixes(tmp_path):
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir()
    sample_file = sample_dir / "sample.bin"
    sample_file.write_bytes(b"sample")
    context_file = tmp_path / "ctx.json"
    expected_context = [{"extractPaths": [sample_file.as_posix()]}]
    context_file.write_text(json.dumps(expected_context), encoding="utf-8")

    param = SpecimenContextParamType()

    assert param.convert(f"file:{sample_file}", None, None) == [
        {
            "extractPaths": [sample_file.as_posix()],
            "installPrefix": sample_dir.as_posix(),
        }
    ]
    assert param.convert(f"dir:{sample_dir}", None, None) == [
        {
            "extractPaths": [sample_dir.as_posix()],
            "installPrefix": sample_dir.as_posix(),
        }
    ]
    assert param.convert(f"context:{context_file}", None, None) == expected_context
