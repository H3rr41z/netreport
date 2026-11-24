from netreport.summarizers.digest import strict_json_schema


def test_strict_json_schema_marks_every_property_required():
    schema = strict_json_schema()

    assert schema["required"] == list(schema["properties"].keys())
    assert schema["additionalProperties"] is False

    for sub_schema in schema["$defs"].values():
        if "properties" in sub_schema:
            assert sub_schema["required"] == list(sub_schema["properties"].keys())
            assert sub_schema["additionalProperties"] is False


def test_strict_json_schema_covers_executive_and_technical_only():
    schema = strict_json_schema()
    assert set(schema["properties"].keys()) == {"executive", "technical"}
