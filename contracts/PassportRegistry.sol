// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

interface IRevocationRegistry {
    function keyRevoked(bytes32) external view returns (bool);
    function passportRevoked(bytes32) external view returns (bool);
    function sourceRevoked(bytes32) external view returns (bool);
}
contract PassportRegistry {
    struct PassportRecord {
        bytes32 passportHash;
        bytes32 sourceRefHash;
        bytes32 evidenceDigest;
        bytes32 issuerKeyId;
        uint64 registeredBlock;
        uint8 transferMethod;
        bool exists;
    }
    address public owner;
    address public registrar;
    IRevocationRegistry public revocations;
    mapping(bytes32 => bool) public authorizedIssuerKeys;
    mapping(bytes32 => PassportRecord) public records;
    mapping(bytes32 => bool) public consumedSourceReferences;
    event PassportRegistered(bytes32 indexed passportId, bytes32 indexed passportHash, bytes32 indexed sourceRefHash, uint8 transferMethod);
    event IssuerAuthorizationChanged(bytes32 indexed issuerKeyId, bool active);
    error NotOwner();
    error NotRegistrar();
    error DestinationMismatch();
    error Replay();
    error InvalidIssuer();
    error Expired();
    modifier onlyOwner(){if(msg.sender!=owner) revert NotOwner();_;}
    modifier onlyRegistrar(){if(msg.sender!=registrar) revert NotRegistrar();_;}
    constructor(address revocationRegistry){owner=msg.sender;registrar=msg.sender;revocations=IRevocationRegistry(revocationRegistry);}
    function setRegistrar(address addr) external onlyOwner {require(addr!=address(0),"invalid registrar");registrar=addr;}
    function setIssuer(bytes32 id, bool active) external onlyOwner {authorizedIssuerKeys[id]=active;emit IssuerAuthorizationChanged(id,active);}
    function register(
        bytes32 passportId,bytes32 passportHash,bytes32 sourceRefHash,bytes32 evidenceDigest,
        bytes32 issuerKeyId,uint256 destinationChainId,uint64 expiresAt,uint8 transferMethod
    ) external onlyRegistrar {
        if(destinationChainId!=block.chainid) revert DestinationMismatch();
        if(block.timestamp>=expiresAt) revert Expired();
        if(records[passportId].exists || consumedSourceReferences[sourceRefHash]) revert Replay();
        if(!authorizedIssuerKeys[issuerKeyId] || revocations.keyRevoked(issuerKeyId) || revocations.passportRevoked(passportId) || revocations.sourceRevoked(sourceRefHash)) revert InvalidIssuer();
        records[passportId]=PassportRecord(passportHash,sourceRefHash,evidenceDigest,issuerKeyId,uint64(block.number),transferMethod,true);
        consumedSourceReferences[sourceRefHash]=true;
        emit PassportRegistered(passportId,passportHash,sourceRefHash,transferMethod);
    }
}