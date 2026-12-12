# SPDX-License-Identifier: AGPL-3.0-only
"""Historical import path; use :mod:`prometheus.investigation_flow.compatibility` instead.

The module object is aliased in ``sys.modules`` so reads, writes and test
monkeypatching against this path keep affecting the implementation.
"""

import sys

import prometheus.investigation_flow.compatibility as _implementation  # noqa: F401

sys.modules[__name__] = _implementation
