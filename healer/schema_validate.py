"""Zero-dependency strict JSON Schema validator for self-heal schemas."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"


class SchemaValidationError(ValueError):
    """Raised when a JSON document fails schema validation."""


def load_schema(name_or_path: str | Path) -> dict[str, Any]:
    path = Path(name_or_path)
    if not path.is_file():
        candidate = SCHEMAS_DIR / str(name_or_path)
        if candidate.is_file():
            path = candidate
        elif not str(name_or_path).endswith(".json") and (SCHEMAS_DIR / f"{name_or_path}.schema.json").is_file():
            path = SCHEMAS_DIR / f"{name_or_path}.schema.json"
        else:
            raise FileNotFoundError(f"Schema not found: {name_or_path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _check_type(value: Any, expected: str, path: str) -> None:
    if expected == "object":
        if not isinstance(value, dict):
            raise SchemaValidationError(f"{path}: expected object, got {type(value).__name__}")
    elif expected == "array":
        if not isinstance(value, list):
            raise SchemaValidationError(f"{path}: expected array, got {type(value).__name__}")
    elif expected == "string":
        if not isinstance(value, str):
            raise SchemaValidationError(f"{path}: expected string, got {type(value).__name__}")
    elif expected == "boolean":
        if type(value) is not bool:
            raise SchemaValidationError(f"{path}: expected boolean, got {type(value).__name__}")
    elif expected == "integer":
        if type(value) is bool or not isinstance(value, int):
            raise SchemaValidationError(f"{path}: expected integer, got {type(value).__name__}")
    elif expected == "number":
        if type(value) is bool or not isinstance(value, (int, float)):
            raise SchemaValidationError(f"{path}: expected number, got {type(value).__name__}")
    elif expected == "null":
        if value is not None:
            raise SchemaValidationError(f"{path}: expected null, got {type(value).__name__}")
    else:
        raise SchemaValidationError(f"{path}: unsupported schema type {expected!r}")


def validate_json(instance: Any, schema: dict[str, Any], path: str = "$") -> None:
    """Validate `instance` against the strict subset of JSON Schema Draft 2020-12 used here."""
    if not isinstance(schema, dict):
        raise SchemaValidationError(f"{path}: invalid schema definition")

    if "type" in schema:
        expected = schema["type"]
        if isinstance(expected, list):
            ok = False
            for t in expected:
                try:
                    _check_type(instance, t, path)
                    ok = True
                    break
                except SchemaValidationError:
                    pass
            if not ok:
                raise SchemaValidationError(f"{path}: expected one of {expected}, got {type(instance).__name__}")
        else:
            _check_type(instance, expected, path)

    if "const" in schema:
        const_val = schema["const"]
        if type(instance) is not type(const_val) or instance != const_val:
            raise SchemaValidationError(f"{path}: expected constant {const_val!r}, got {instance!r}")

    if "enum" in schema:
        if not any(type(instance) is type(opt) and instance == opt for opt in schema["enum"]):
            raise SchemaValidationError(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise SchemaValidationError(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise SchemaValidationError(f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            raise SchemaValidationError(f"{path}: string does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and type(instance) is not bool:
        if "minimum" in schema and instance < schema["minimum"]:
            raise SchemaValidationError(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise SchemaValidationError(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            raise SchemaValidationError(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            raise SchemaValidationError(f"{path}: array length {len(instance)} > maxItems {schema['maxItems']}")
        if "items" in schema:
            item_schema = schema["items"]
            for idx, item in enumerate(instance):
                validate_json(item, item_schema, f"{path}[{idx}]")

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req_key in schema.get("required", ()):
            if req_key not in instance:
                raise SchemaValidationError(f"{path}: missing required field {req_key!r}")
        addl = schema.get("additionalProperties", True)
        for key, val in instance.items():
            child_path = f"{path}.{key}"
            if key in props:
                validate_json(val, props[key], child_path)
            else:
                if addl is False:
                    raise SchemaValidationError(f"{path}: unexpected field {key!r}")
                if isinstance(addl, dict):
                    validate_json(val, addl, child_path)
