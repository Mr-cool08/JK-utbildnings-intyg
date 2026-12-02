"""Administrative routes and request handling."""

from .http import blueprint as blueprint
# Importera ruttmodulerna så att deras vyer registreras på Blueprinten.
from . import accounts, advanced, applications, authentication, certificates, companies, pages  # noqa: F401
from . import categories  # noqa: F401
from . import integrations  # noqa: F401
from . import operations  # noqa: F401
from . import reminders  # noqa: F401
from . import settings  # noqa: F401
from . import audit  # noqa: F401
from . import administrators, recovery  # noqa: F401

__all__ = ["blueprint"]

# Copyright (c) Liam Suorsa and Mika Suorsa
