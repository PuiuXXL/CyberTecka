// Public, deterministic AHPQ2-LAB-2 test material; never live session secrets.
// Generated with the backend reference and the seed stored in the fixture below.
export const HANDSHAKE_EXAMPLE = {
  "source": "frontend/tests/fixtures/handshake-example.json",
  "message": "Hello, Security Node!",
  "sessionId": "7777777777777777777777777777777777777777777777777777777777777777",
  "seedA": "a6c0ab5d6b451b633807fa8797f2ce62ae0cf18efb016ed0530d6435f64a52ca",
  "matrixBPrefix": "7c7e0c7e6123250e3905d561d57ddb50",
  "matrixBBytes": 20480,
  "publicA": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
  "ciphertextLwePrefix": "5568b774b83fc901557ff95ede70b453",
  "ciphertextLweBytes": 20992,
  "publicB": "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
  "secretLwe": "a56242f11f681f35fc01284edcceb4735564ba72ab277a98562bd8e00962493e",
  "secretX25519": "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
  "keyAgentToNode": "7299aab810d4ed08d039f1a9f16335b16473d13b975608a0dfd9ac385928a8b0",
  "keyNodeToAgent": "d4b0a54f1f6f9b03cc7b61cbd0ea75ec3a08a75d99c76741f985f53bbbea02e9",
  "ivAgentToNode": "28881322492d30fb60d6e897",
  "confirmations": [
    "10ac345361442fb930c8f581ea3b49b4470d2777e9c5b09d4068ad6d85bd9c6723f278c5edc7b4dba8e7ad5b59e841ec",
    "1f091e33953e4e479f77fc3df87fa247f4b60b5f8e457675de51b62b1528361fed882550fb6632e7c996e70fb0a0beb7",
    "b08b54ea931941373cd5e28c4aaa6a719ac6fc8cb411e913b5290ddc2de1598e9487ff55dbcaa28ec09c208e248c9456",
    "2e6b452f22e50b68eeb0a2946410414199dd8d9cb4f418da25c0d41f43f806fdd984d5901d98c8ddef5313f8b603d9a6"
  ]
} as const;
