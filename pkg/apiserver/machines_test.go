package apiserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateMachine(t *testing.T) {
	ctx := t.Context()
	router, _ := NewAPITest(t, ctx)

	// Create machine with invalid format
	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader("test"))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"message":"invalid character 'e' in literal true (expecting 'r')"}`, w.Body.String())

	// Create machine with invalid input
	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(`{"test": "test"}`))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnprocessableEntity, w.Code)
	assert.JSONEq(t, `{"message":"validation failure list:\nmachine_id in body is required\npassword in body is required"}`, w.Body.String())

	// Create machine
	b, err := json.Marshal(MachineTest)
	require.NoError(t, err)

	body := string(b)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
	assert.Empty(t, w.Body.String())
}

func TestCreateMachineIDValidation(t *testing.T) {
	ctx := t.Context()
	router, _ := NewAPITest(t, ctx)

	tests := []struct {
		machineID string
		wantCode  int
	}{
		{"a1b2c3d4e5f6JTvrUvmPEtdN", http.StatusCreated},
		{"my-machine_01.example.com", http.StatusCreated},
		{"agent@192.168.1.1", http.StatusCreated},
		{"agent@fe80::1%eth0", http.StatusCreated},
		{"été", http.StatusCreated},
		{"", http.StatusUnprocessableEntity},
		{"web-$(id)", http.StatusUnprocessableEntity},
		{"web-`id`", http.StatusUnprocessableEntity},
		{"web;id", http.StatusUnprocessableEntity},
		{"web id", http.StatusUnprocessableEntity},
		{"web\n", http.StatusUnprocessableEntity},
		{"web\x1b[31m", http.StatusUnprocessableEntity},
		{`web\id`, http.StatusUnprocessableEntity},
		{`web"id`, http.StatusUnprocessableEntity},
		{"<b>web</b>", http.StatusUnprocessableEntity},
		{"--all", http.StatusUnprocessableEntity},
		{strings.Repeat("a", 255), http.StatusCreated},
		{strings.Repeat("a", 256), http.StatusUnprocessableEntity},
	}

	for _, tc := range tests {
		t.Run(tc.machineID, func(t *testing.T) {
			regReq := MachineTest
			regReq.MachineID = &tc.machineID
			b, err := json.Marshal(regReq)
			require.NoError(t, err)

			w := httptest.NewRecorder()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(string(b)))
			require.NoError(t, err)
			req.Header.Add("User-Agent", UserAgent)
			router.ServeHTTP(w, req)

			require.Equal(t, tc.wantCode, w.Code, w.Body.String())

			if tc.wantCode == http.StatusUnprocessableEntity {
				require.Contains(t, w.Body.String(), "machine_id in body")
			}
		})
	}
}

func TestCreateMachineWithForwardedFor(t *testing.T) {
	ctx := t.Context()
	router, config := NewAPITestForwardedFor(t)
	router.TrustedPlatform = "X-Real-IP"

	// Create machine
	b, err := json.Marshal(MachineTest)
	require.NoError(t, err)

	body := string(b)

	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.Header.Add("X-Real-Ip", "1.1.1.1")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
	assert.Empty(t, w.Body.String())

	ip := GetMachineIP(t, *MachineTest.MachineID, config.API.Server.DbConfig)

	assert.Equal(t, "1.1.1.1", ip)
}

func TestCreateMachineWithForwardedForNoConfig(t *testing.T) {
	ctx := t.Context()
	router, config := NewAPITest(t, ctx)

	// Create machine
	b, err := json.Marshal(MachineTest)
	require.NoError(t, err)

	body := string(b)

	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.Header.Add("X-Real-IP", "1.1.1.1")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
	assert.Empty(t, w.Body.String())

	ip := GetMachineIP(t, *MachineTest.MachineID, config.API.Server.DbConfig)

	// For some reason, the IP is empty when running tests
	// if no forwarded-for headers are present
	assert.Empty(t, ip)
}

func TestCreateMachineWithoutForwardedFor(t *testing.T) {
	ctx := t.Context()
	router, config := NewAPITestForwardedFor(t)

	// Create machine
	b, err := json.Marshal(MachineTest)
	require.NoError(t, err)

	body := string(b)

	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
	assert.Empty(t, w.Body.String())

	ip := GetMachineIP(t, *MachineTest.MachineID, config.API.Server.DbConfig)

	// For some reason, the IP is empty when running tests
	// if no forwarded-for headers are present
	assert.Empty(t, ip)
}

func TestCreateMachineAlreadyExist(t *testing.T) {
	ctx := t.Context()
	router, _ := NewAPITest(t, ctx)

	body := CreateTestMachine(t, ctx, router, "")

	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, `{"message":"user 'test': user already exist"}`, w.Body.String())
}

func TestAutoRegistration(t *testing.T) {
	ctx := t.Context()
	router, _ := NewAPITest(t, ctx)

	// Invalid registration token / valid source IP
	regReq := MachineTest
	regReq.RegistrationToken = invalidRegistrationToken
	b, err := json.Marshal(regReq)
	require.NoError(t, err)

	body := string(b)

	w := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.RemoteAddr = "127.0.0.1:4242"
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Invalid registration token / invalid source IP
	regReq = MachineTest
	regReq.RegistrationToken = invalidRegistrationToken
	b, err = json.Marshal(regReq)
	require.NoError(t, err)

	body = string(b)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.RemoteAddr = "42.42.42.42:4242"
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// valid registration token / invalid source IP
	regReq = MachineTest
	regReq.RegistrationToken = validRegistrationToken
	b, err = json.Marshal(regReq)
	require.NoError(t, err)

	body = string(b)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.RemoteAddr = "42.42.42.42:4242"
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Valid registration token / valid source IP
	regReq = MachineTest
	regReq.RegistrationToken = validRegistrationToken
	b, err = json.Marshal(regReq)
	require.NoError(t, err)

	body = string(b)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.RemoteAddr = "127.0.0.1:4242"
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusAccepted, w.Code)

	// No token / valid source IP
	regReq = MachineTest
	regReq.MachineID = new("test2")
	b, err = json.Marshal(regReq)
	require.NoError(t, err)

	body = string(b)

	w = httptest.NewRecorder()
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, "/v1/watchers", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Add("User-Agent", UserAgent)
	req.RemoteAddr = "127.0.0.1:4242"
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)
}
