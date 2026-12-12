# SPDX-License-Identifier: AGPL-3.0-only
"""Historical import path; use :mod:`prometheus.knowledge_base.classifier` instead.

The module object is aliased in ``sys.modules`` so reads, writes and test
monkeypatching against this path keep affecting the implementation.
"""

import sys

import prometheus.knowledge_base.classifier as _implementation  # noqa: F401

sys.modules[__name__] = _implementation
