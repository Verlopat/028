// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

contract EvidenceRegistry {
    address public owner;
    mapping(address => bool) public authorizedIssuers;
    event IssuerAuthorizationChanged(address indexed issuer, bool active);
    error UnauthorizedIssuer();
    error NotOwner();
    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }
    constructor() { owner = msg.sender; authorizedIssuers[msg.sender] = true; }
    function setIssuer(address issuer, bool active) external onlyOwner { authorizedIssuers[issuer] = active; emit IssuerAuthorizationChanged(issuer, active); }
    struct Evidence {bytes32 digest; address issuer; uint64 blockNumber; uint64 createdAt; uint64 nonce;}
    mapping(bytes32 => Evidence) public reports;
    mapping(address => uint64) public issuerNonces;
    event EvidenceCommitted(bytes32 indexed reportId, bytes32 indexed evidenceDigest, address indexed issuer, uint256 nonce);
    error ReportAlreadyExists();
    error EmptyDigest();
    function commit(bytes32 reportId, bytes32 evidenceDigest) external {
        if (!authorizedIssuers[msg.sender]) revert UnauthorizedIssuer();
        if (reports[reportId].issuer != address(0)) revert ReportAlreadyExists();
        if (evidenceDigest == bytes32(0)) revert EmptyDigest();
        uint64 nonce = ++issuerNonces[msg.sender];
        reports[reportId] = Evidence(evidenceDigest,msg.sender,uint64(block.number),uint64(block.timestamp),nonce);
        emit EvidenceCommitted(reportId,evidenceDigest,msg.sender,nonce);
    }
}