// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

contract RevocationRegistry {
    address public owner;
    mapping(bytes32 => bool) public keyRevoked;
    mapping(bytes32 => bool) public passportRevoked;
    mapping(bytes32 => bool) public sourceRevoked;
    event KeyRevocation(bytes32 indexed keyId, bool revoked);
    event PassportRevocation(bytes32 indexed passportId, bool revoked);
    event SourceRevocation(bytes32 indexed sourceRef, bool revoked);
    error NotOwner();
    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }
    constructor() { owner = msg.sender; }
    function setKeyRevoked(bytes32 id, bool revoked) external onlyOwner { keyRevoked[id] = revoked; emit KeyRevocation(id,revoked); }
    function setPassportRevoked(bytes32 id, bool revoked) external onlyOwner { passportRevoked[id] = revoked; emit PassportRevocation(id,revoked); }
    function setSourceRevoked(bytes32 id, bool revoked) external onlyOwner { sourceRevoked[id] = revoked; emit SourceRevocation(id,revoked); }
}