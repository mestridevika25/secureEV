// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SecurityEventAnchor {
    address public immutable owner;
    mapping(bytes32 => bytes32) public anchoredDigests;

    event EventAnchored(
        bytes32 indexed eventId,
        bytes32 indexed digest,
        uint256 timestamp
    );

    error Unauthorized();
    error EmptyIdentifier();
    error ConflictingDigest();

    constructor() {
        owner = msg.sender;
    }

    function anchor(bytes32 eventId, bytes32 digest) external {
        if (msg.sender != owner) revert Unauthorized();
        if (eventId == bytes32(0) || digest == bytes32(0)) revert EmptyIdentifier();

        bytes32 existingDigest = anchoredDigests[eventId];
        if (existingDigest == digest) return;
        if (existingDigest != bytes32(0)) revert ConflictingDigest();

        anchoredDigests[eventId] = digest;
        emit EventAnchored(eventId, digest, block.timestamp);
    }
}
