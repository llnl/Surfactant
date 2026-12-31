import io
import json

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from surfactant.output.cyclonedx_writer import write_sbom
from surfactant.sbomtypes import SBOM, Software


@pytest.mark.parametrize("relationship", ["Uses", "DEPENDS_ON", "Requires", "DYNAMIC_LINK"])
def test_cyclonedx_preserves_direct_dependencies(relationship):
    archive = Software(fileName=["bundle.zip"], containerPath=[])
    app = Software(fileName=["app"], containerPath=[f"{archive.UUID}/app"])
    library = Software(fileName=["libexample.so"], containerPath=[])
    sbom = SBOM(software=[archive, app, library])
    sbom.create_relationship(archive.UUID, app.UUID, "Contains")
    sbom.create_relationship(app.UUID, library.UUID, relationship)

    output = io.StringIO()
    write_sbom(sbom, output)
    payload = output.getvalue()
    assert JsonStrictValidator(SchemaVersion.V1_5).validate_str(payload) is None

    document = json.loads(payload)
    refs = {component["bom-ref"] for component in document["components"]}
    assert refs == {archive.UUID, app.UUID, library.UUID}
    edges = {
        (row["ref"], target)
        for row in document["dependencies"]
        for target in row.get("dependsOn", [])
    }
    assert edges == {(archive.UUID, app.UUID), (app.UUID, library.UUID)}
