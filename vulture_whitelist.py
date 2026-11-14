# noqa
"""
Vulture whitelist for DjangoAPI Guard.

This file contains false positive suppressions for vulture.
Add items here that are used but vulture incorrectly reports as unused.
This file is excluded from linting.
"""

import typing

_ = typing


# Django specific - these are used by Django's middleware/routing
# and may appear unused to static analysis
process_request
process_response
process_view
process_exception
get_response

# Pydantic model fields - these are used but may appear unused
Config
Field
validator
root_validator
model_config
field_validator
model_validator

# Test fixtures, parameters and pytest specific
fixture
mark
parametrize
raises
warns
deprecated_call
approx
skip
xfail
usefixtures
filterwarnings
cleanup_ipban_singleton
cleanup_ipinfo_singleton
cleanup_singleton
cleanup_suspatterns_singleton
mock_hour
expected_fields
missing_header
reset_state
clean_rate_limiter
reset_headers_manager
exc_tb
exc_type
exc_val

# Context managers and generators
__enter__
__exit__

# Protocol methods that may be implemented but not directly called
__getitem__
__setitem__
__delitem__
__contains__
__len__
__iter__
__next__
__reversed__
__missing__

# Redis and caching related
redis_client
cache_key
cache_prefix
cache_ttl

# Security headers and middleware specific
security_headers
custom_headers
cors_origins
trusted_hosts

# Type hints and typing related
TypeVar
Generic
Protocol
TypedDict
Literal
Any
NoReturn
ClassVar

# Logging related
debug
info
warning
error
critical
exception
log

# Common test helpers and mocks
mock
patch
MagicMock
PropertyMock
call
call_args
call_args_list
called
call_count

# DjangoAPI Guard specific patterns
block_duration
allowed_hosts
auto_ban_threshold
global_rate_limit
custom_rate_limit_func
whitelist_mode
blacklist_mode
ip_whitelist
ip_blacklist
request_id
attack_detected
penetration_attempt
intrusion_attempt

# Django calls a system check by keyword, check(app_configs=app_configs, databases=databases)
# (django/core/checks/registry.py:89), so check_declared_path_params keeps the name it ignores
app_configs

# process_view is a documented middleware hook (README.md:934): Django calls it by position
# (django/core/handlers/base.py:185-187), and a subclass may pass Django's names by keyword
view_args
view_kwargs
