// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice Deliberately weak B3 research baseline: a destination-only claim.
/// @dev No source proof, authorized signer, checkpoint, or finality is checked.
///      Claims are unverified assertions and MUST NOT be treated as evidence.
contract DestinationOnlyRegistry {
    struct UnverifiedClaim {
        bytes32 assertedDigest;
        address submitter;
        uint64 blockNumber;
        bool exists;
    }
    mapping(bytes32 => UnverifiedClaim) public claims;
    event UnverifiedClaimRecorded(bytes32 indexed claimId, bytes32 indexed assertedDigest, address submitter);
    error DuplicateClaim();

    function recordUnverifiedClaim(bytes32 claimId, bytes32 assertedDigest) external {
        if (claims[claimId].exists) revert DuplicateClaim();
        claims[claimId] = UnverifiedClaim(assertedDigest, msg.sender, uint64(block.number), true);
        emit UnverifiedClaimRecorded(claimId, assertedDigest, msg.sender);
    }
}
