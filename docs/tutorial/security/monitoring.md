---

title: Security Monitoring - DjangoAPI Guard
description: Guide to monitoring and analyzing security events in DjangoAPI Guard
keywords: security monitoring, logging, analytics, djangoapi guard
---

Security Monitoring
==================

DjangoAPI Guard provides robust security logging capabilities for monitoring and analytics.

___

Basic Logging
-------------

```python
GUARD_SECURITY_CONFIG = SecurityConfig(custom_log_file="security.log")
```

If the file cannot be created or opened (a read-only file system, a missing permission), the middleware logs a `Failed to create log file` warning at startup and keeps logging to the console only; it does not raise.

___

Passive Mode for Penetration Detection
---------------------------------------

```python
GUARD_SECURITY_CONFIG = SecurityConfig(
    enable_penetration_detection=True,
    passive_mode=True,  # Log but don't block
)
```

___

Configurable Log Levels
------------------------

```python
GUARD_SECURITY_CONFIG = SecurityConfig(
    log_request_level="INFO", log_suspicious_level="WARNING"
)
```

___

Log Analysis
------------

DjangoAPI Guard logs contain valuable security intelligence, including:

- IP addresses attempting suspicious actions
- Pattern matches indicating attack vectors
- Geographic origins of traffic
- Rate limiting violations
- Cloud provider origins
