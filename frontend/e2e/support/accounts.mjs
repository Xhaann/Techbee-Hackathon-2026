// Accounts the isolated test server creates. Test-only credentials for a throwaway store; they exist nowhere else.
// e2e.operator never opens an incident, so its isolation checks see an empty queue; the lifecycle test uses e2e.operator2.
export const ACCOUNTS = [
  { username: "e2e.manager", password: "manager-password-123", role: "incident_manager" },
  { username: "e2e.operator", password: "operator-password-123", role: "operator" },
  { username: "e2e.operator2", password: "operator2-password-123", role: "operator" },
  { username: "e2e.viewer", password: "viewer-password-1234", role: "viewer" },
];
