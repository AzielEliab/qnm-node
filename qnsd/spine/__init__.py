"""AZN-SPINE-FRAME-1.0 sender and receiver.

The wire is the vendored aznet contract. Carriers move raw frame
bytes. Verification stays above every carrier.

Author: Aziel Eliab
License: Apache-2.0
"""

from qnsd.spine.pin import CONTRACT_COMMIT, D2D_COMMIT

__all__ = ["CONTRACT_COMMIT", "D2D_COMMIT"]
