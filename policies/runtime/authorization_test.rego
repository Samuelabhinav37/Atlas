package atlas.runtime_test

import rego.v1

sample := {"user": {"tenant_id": "a", "user_id": "u", "scopes": ["sql_query:execute"]},
           "agent": {"denied_tools": []}, "tool": "sql_query"}

test_scoped_allow if {
    result := data.atlas.runtime.decision with input as sample
    result.allow
    result.version == "atlas-runtime-v1"
}

test_missing_scope_denied if {
    result := data.atlas.runtime.decision with input as sample with input.user.scopes as []
    not result.allow
}

test_deployment_deny if {
    result := data.atlas.runtime.decision with input as sample with data.atlas_config.denied_tools as ["sql_query"]
    not result.allow
}

test_missing_tenant_denied if {
    result := data.atlas.runtime.decision with input as sample with input.user.tenant_id as ""
    not result.allow
}
