package main

import (
	"testing"
)

func TestValidateControlPlaneURL(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		pinnedMeshIP string
		wantErr      bool
	}{
		{
			name:    "https primary domain allowed",
			raw:     "https://elektrine.com",
			wantErr: false,
		},
		{
			name:    "https api domain allowed",
			raw:     "https://api.elektrine.com",
			wantErr: false,
		},
		{
			name:    "https origin domain allowed",
			raw:     "https://origin.elektrine.com",
			wantErr: false,
		},
		{
			name:    "https cgnat ip allowed without pin",
			raw:     "https://100.64.0.1:8443",
			wantErr: false,
		},
		{
			name:    "plaintext http cgnat rejected without pinned mesh ip",
			raw:     "http://100.64.0.1:4000",
			wantErr: true,
		},
		{
			name:         "plaintext http cgnat allowed when matching pinned mesh ip",
			raw:          "http://100.64.0.1:4000",
			pinnedMeshIP: "100.64.0.1",
			wantErr:      false,
		},
		{
			name:         "plaintext http cgnat rejected on mismatched pinned mesh ip",
			raw:          "http://100.64.0.2:4000",
			pinnedMeshIP: "100.64.0.1",
			wantErr:      true,
		},
		{
			name:         "plaintext http public ip rejected even if pinned",
			raw:          "http://198.51.100.10:4000",
			pinnedMeshIP: "198.51.100.10",
			wantErr:      true,
		},
		{
			name:    "plaintext http elektrine domain rejected",
			raw:     "http://elektrine.com",
			wantErr: true,
		},
		{
			name:    "https untrusted domain rejected",
			raw:     "https://evil.example",
			wantErr: true,
		},
		{
			name:    "userinfo rejected",
			raw:     "https://user:pass@elektrine.com",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateControlPlaneURL(tc.raw, tc.pinnedMeshIP)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for raw=%q pinned=%q, got nil", tc.raw, tc.pinnedMeshIP)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for raw=%q pinned=%q: %v", tc.raw, tc.pinnedMeshIP, err)
			}
		})
	}
}
