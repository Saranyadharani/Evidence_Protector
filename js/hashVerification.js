/**
 * Hash Verification Utilities for Chain of Custody
 */

function verifyHashIntegrity(hash1, hash2) {
    if (!hash1 || !hash2) return { verified: false, reason: 'Missing hash data' };
    return {
        verified: hash1 === hash2,
        reason: hash1 === hash2 ? 'Hash matches' : 'Hash mismatch - potential tampering'
    };
}

function generateHashPreview(hash) {
    if (!hash) return 'N/A';
    if (hash.length <= 16) return hash;
    return `${hash.substring(0, 8)}...${hash.substring(hash.length - 8)}`;
}

function validateCustodyChain(nodes) {
    const warnings = [];
    let previousHash = null;
    
    for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        
        // Check for hash continuity
        if (previousHash && node.hash && previousHash !== node.hash) {
            warnings.push({
                index: i,
                node: node.label,
                message: 'Hash changed between steps',
                severity: 'warning'
            });
        }
        
        previousHash = node.hash;
    }
    
    return warnings;
}

function calculateChainIntegrity(nodes) {
    let verifiedCount = 0;
    let warningCount = 0;
    
    for (const node of nodes) {
        if (node.status === 'verified') verifiedCount++;
        if (node.status === 'warning') warningCount++;
    }
    
    const integrityScore = nodes.length > 0 ? (verifiedCount / nodes.length) * 100 : 100;
    
    return {
        score: Math.round(integrityScore),
        verifiedCount,
        warningCount,
        totalNodes: nodes.length
    };
}