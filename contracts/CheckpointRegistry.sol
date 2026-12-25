// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

contract CheckpointRegistry {
    struct Checkpoint { bytes32 blockHash; bytes32 receiptsRoot; bytes32 transactionsRoot; uint64 anchoredAt; bool exists; }
    address public owner;
    mapping(uint256 => Checkpoint) public checkpoints;
    event CheckpointPinned(uint256 indexed sourceBlock, bytes32 indexed blockHash, bytes32 receiptsRoot, bytes32 transactionsRoot);
    error NotOwner();
    error AlreadyPinned();
    modifier onlyOwner() { if (msg.sender != owner) revert NotOwner(); _; }
    constructor() { owner = msg.sender; }
    function pin(uint256 sourceBlock, bytes32 blockHash, bytes32 receiptsRoot, bytes32 transactionsRoot) external onlyOwner {
        if (checkpoints[sourceBlock].exists) revert AlreadyPinned();
        checkpoints[sourceBlock] = Checkpoint(blockHash,receiptsRoot,transactionsRoot,uint64(block.timestamp),true);
        emit CheckpointPinned(sourceBlock,blockHash,receiptsRoot,transactionsRoot);
    }
}