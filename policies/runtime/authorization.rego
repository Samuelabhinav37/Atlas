package atlas.runtime

import rego.v1

default allow := false

allow if {
    is_string(input.user.tenant_id)
    input.user.tenant_id != ""
    is_string(input.user.user_id)
    input.user.user_id != ""
    authorized_scope
    not deployment_denied
    not input.tool in input.agent.denied_tools
}

deployment_denied if {
    input.tool in data.atlas_config.denied_tools
}

authorized_scope if {
    concat(":", [input.tool, "execute"]) in input.user.scopes
}

authorized_scope if {
    "admin:all" in input.user.scopes
}

decision := {"allow": allow, "version": "atlas-runtime-v1"}
