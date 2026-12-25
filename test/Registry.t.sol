// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "../contracts/EvidenceRegistry.sol";
import "../contracts/RevocationRegistry.sol";
import "../contracts/PassportRegistry.sol";
import "../contracts/CheckpointRegistry.sol";
import "../contracts/DestinationOnlyRegistry.sol";
contract RegistryTest {
    function testCommit() public {
        EvidenceRegistry r = new EvidenceRegistry();
        r.commit(bytes32(uint256(1)),bytes32(uint256(2)));
        (bytes32 d,address issuer,,,) = r.reports(bytes32(uint256(1)));
        require(d == bytes32(uint256(2)) && issuer == address(this),"commit failure");
    }
    function testRegisterReplay() public {
        RevocationRegistry rev = new RevocationRegistry();
        PassportRegistry p = new PassportRegistry(address(rev));
        bytes32 issuer=bytes32(uint256(10));p.setIssuer(issuer,true);
        p.register(bytes32(uint256(1)),bytes32(uint256(2)),bytes32(uint256(3)),bytes32(uint256(4)),issuer,block.chainid,type(uint64).max,1);
        require(p.consumedSourceReferences(bytes32(uint256(3))),"not consumed");
        (bool success,)=address(p).call(abi.encodeWithSelector(p.register.selector,bytes32(uint256(2)),bytes32(uint256(2)),bytes32(uint256(3)),bytes32(uint256(4)),issuer,block.chainid,type(uint64).max,uint8(1)));
        require(!success,"replay allowed");
    }
    function testRevokedIssuer() public {
        RevocationRegistry rev = new RevocationRegistry();
        PassportRegistry p = new PassportRegistry(address(rev));
        bytes32 issuer=bytes32(uint256(10));p.setIssuer(issuer,true);rev.setKeyRevoked(issuer,true);
        (bool success,)=address(p).call(abi.encodeWithSelector(p.register.selector,bytes32(uint256(1)),bytes32(uint256(2)),bytes32(uint256(3)),bytes32(uint256(4)),issuer,block.chainid,type(uint64).max,uint8(1)));
        require(!success,"revoked issuer accepted");
    }
    function testCheckpointImmutable() public {
        CheckpointRegistry cp = new CheckpointRegistry();
        cp.pin(123,bytes32(uint256(4)),bytes32(uint256(5)),bytes32(uint256(8)));
        (bytes32 hash,bytes32 root,bytes32 txroot,,bool exists)=cp.checkpoints(123);
        require(exists && hash==bytes32(uint256(4)) && root==bytes32(uint256(5)) && txroot==bytes32(uint256(8)),"checkpoint mismatch");
        (bool success,)=address(cp).call(abi.encodeWithSelector(cp.pin.selector,uint256(123),bytes32(uint256(6)),bytes32(uint256(7)),bytes32(uint256(9))));
        require(!success,"overwritten checkpoint");
    }
    function testUnverifiedBaselineCanStoreFalseClaim() public {
        DestinationOnlyRegistry baseline = new DestinationOnlyRegistry();
        bytes32 bogusClaim=bytes32(uint256(101));
        bytes32 falseDigest=bytes32(uint256(202));
        baseline.recordUnverifiedClaim(bogusClaim,falseDigest);
        (bytes32 claimed,address sender,,bool exists)=baseline.claims(bogusClaim);
        require(exists && claimed==falseDigest && sender==address(this),"B3 baseline failed");
        (bool success,)=address(baseline).call(
            abi.encodeWithSelector(baseline.recordUnverifiedClaim.selector,bogusClaim,bytes32(uint256(203))));
        require(!success,"duplicate B3 claim accepted");
    }
}
