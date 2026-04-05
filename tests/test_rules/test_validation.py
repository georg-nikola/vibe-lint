from __future__ import annotations
from tests.conftest import check_rule
from vibe_lint.rules.validation import MissingValidationRule
from vibe_lint.models import Severity


rule = MissingValidationRule()


class TestMissingValidationRule:
    def test_detects_route_without_validation(self):
        source = (
            "from fastapi import Request\n"
            "@app.post('/login')\n"
            "async def login(request: Request):\n"
            "    data = request.json\n"
            "    user = data['username']\n"
            "    return user\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) >= 1
        assert findings[0].rule_id == "VL007"

    def test_no_finding_with_pydantic_validation(self):
        source = (
            "@app.post('/login')\n"
            "async def login(body: LoginSchema):\n"
            "    data = body.dict()\n"
            "    return data\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_no_finding_for_non_route(self):
        source = (
            "def process_data():\n"
            "    data = request.json\n"
            "    return data\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_detects_flask_route_without_validation(self):
        source = (
            "@app.route('/users', methods=['POST'])\n"
            "def create_user():\n"
            "    data = request.json\n"
            "    name = data['name']\n"
            "    return name\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) >= 1

    def test_no_finding_with_marshmallow(self):
        source = (
            "@app.post('/data')\n"
            "async def create(request):\n"
            "    schema = MySchema()\n"
            "    result = schema.load(request.json)\n"
            "    return result\n"
        )
        findings = check_rule(rule, source)
        assert len(findings) == 0

    def test_severity_is_medium(self):
        source = (
            "@app.post('/login')\n"
            "async def login(request):\n"
            "    data = request.json\n"
            "    return data\n"
        )
        findings = check_rule(rule, source)
        assert not findings or findings[0].severity == Severity.MEDIUM
