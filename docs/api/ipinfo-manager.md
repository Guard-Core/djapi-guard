---

title: IPInfoManager API - DjangoAPI Guard
description: API documentation for IP geolocation and country-based filtering using IPInfo's database
keywords: ip geolocation, country filtering, ipinfo integration, location detection
---

IPInfoManager
=============

The `IPInfoManager` class handles IP geolocation using IPInfo's database with a singleton pattern.

___

Methods
-------

```python
def initialize(self):
    """Initialize and download the database if needed."""


def get_country(self, ip: str) -> str | None:
    """Get country code for an IP address."""


def close(self):
    """Close the database connection."""
```

`get_country` tells three outcomes apart. An address the database does not hold returns `None`. A database that is not loaded returns `None` until the first load attempt ends, then raises `guard_core.exceptions.GeoDatabaseLoadError`. A lookup that fails raises `guard_core.exceptions.GeoLookupFailedError`. A country rule answers both errors under `fail_secure`, so call `get_country` yourself inside a `try` block when the database may not be loaded, for example on a host with no internet access and no file at `db_path`.

___

Usage Example
-------------

```python
from djangoapi_guard import IPInfoManager
from guard_core.exceptions import GeoDatabaseLoadError

ipinfo_db = IPInfoManager(token="your_token")
ipinfo_db.initialize()

try:
    country = ipinfo_db.get_country("8.8.8.8")
except GeoDatabaseLoadError:
    country = None  # the database did not load
print(f"Country: {country}")  # Output: "US"
```
