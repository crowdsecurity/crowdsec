package appsecacquisition

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"gopkg.in/tomb.v2"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	corazatypes "github.com/corazawaf/coraza/v3/types"

	"github.com/crowdsecurity/crowdsec/pkg/appsec"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/allowlists"
	"github.com/crowdsecurity/crowdsec/pkg/appsec/webbotauth"
	"github.com/crowdsecurity/crowdsec/pkg/metrics"
	"github.com/crowdsecurity/crowdsec/pkg/pipeline"
)

// that's the runtime structure of the Application security engine as seen from the acquis
type AppsecRunner struct {
	inChan                 chan appsec.ParsedRequest
	UUID                   string
	AppsecRuntime          *appsec.AppsecRuntimeConfig //this holds the actual appsec runtime config, rules, remediations, hooks etc.
	AppsecInbandEngine     coraza.WAF
	AppsecOutbandEngine    coraza.WAF
	Labels                 map[string]string
	logger                 *log.Entry
	appsecAllowlistsClient *allowlists.AppsecAllowlist
	botAuth                *webbotauth.Verifier
	outOfBandChan          chan *outOfBandJob
	droppedSinceWarn       int
	lastDropWarn           time.Time
}

const (
	// Each queued request holds its body (up to max_body_size), so keep the
	// backlog small: it absorbs bursts, sustained overload drops.
	outOfBandQueuePerRoutine  = 64
	outOfBandDropWarnInterval = time.Minute
)

// ruleIDDirective matches the generated id so dedup can ignore it: rules that
// differ only by id (same content, different position) are duplicates.
var ruleIDDirective = regexp.MustCompile(`"id:\d+,phase:`)

func (*AppsecRunner) MergeDedupRules(collections []appsec.AppsecCollection, logger *log.Entry) string {
	var rulesArr []string
	dedupRules := make(map[string]struct{})
	discarded := 0

	for _, collection := range collections {
		// Dedup *our* rules, ignoring the generated id.
		for _, rule := range collection.Rules {
			key := ruleIDDirective.ReplaceAllString(rule, `"id:,phase:`)
			if _, ok := dedupRules[key]; ok {
				discarded++
				logger.Debugf("Discarding duplicate rule : %s", rule)
				continue
			}
			rulesArr = append(rulesArr, rule)
			dedupRules[key] = struct{}{}
		}
		// Don't mess up with native modsec rules
		rulesArr = append(rulesArr, collection.NativeRules...)
	}
	if discarded > 0 {
		logger.Warningf("%d rules were discarded as they were duplicates", discarded)
	}

	return strings.Join(rulesArr, "\n")
}

// newEngine builds the coraza engine for one band, honoring the rules
// disabled by on_load hooks.
func (r *AppsecRunner) newEngine(datadir string, band string, collections []appsec.AppsecCollection, opts appsec.AppsecSubEngineOpts, disabledTags []string, disabledIDs []int) (coraza.WAF, error) {
	logger := r.logger.Dup().WithField("band", band)

	//While loading rules, we dedup rules based on their content, while keeping the order
	rules := r.MergeDedupRules(collections, logger)
	if limit := r.AppsecRuntime.ArgumentsLimit; limit > 0 {
		// Last, so it wins over any SecArgumentsLimit from the rules.
		rules += fmt.Sprintf("\nSecArgumentsLimit %d", limit)
	}

	cfg := coraza.NewWAFConfig().WithDirectives(rules).WithRootFS(os.DirFS(datadir)).WithDebugLogger(appsec.NewCrzLogger(logger))
	if !opts.DisableBodyInspection {
		cfg = cfg.WithRequestBodyAccess()
	} else {
		log.Warningf("Disabling body inspection, %s rules will not be able to match on body's content.", band)
	}
	if opts.RequestBodyInMemoryLimit != nil {
		cfg = cfg.WithRequestBodyInMemoryLimit(*opts.RequestBodyInMemoryLimit)
	}
	engine, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("unable to initialize %s engine : %w", band, err)
	}

	for _, tag := range disabledTags {
		engine.GetRuleGroup().DeleteByTag(tag)
	}

	for _, id := range disabledIDs {
		engine.GetRuleGroup().DeleteByID(id)
	}

	r.logger.Tracef("Loaded %s rules: %+v", band, engine.GetRuleGroup().GetRules())

	return engine, nil
}

// InitInBand prepares the runner to serve bouncer requests.
func (r *AppsecRunner) InitInBand(datadir string) error {
	var err error

	rt := r.AppsecRuntime

	r.AppsecInbandEngine, err = r.newEngine(datadir, "inband", rt.InBandRules, rt.Config.InbandOptions, rt.DisabledInBandRulesTags, rt.DisabledInBandRuleIds)
	if err != nil {
		return err
	}

	// Materialize the fingerprint-dump dir under data_dir. Failure doesn't prevent startup.
	r.AppsecRuntime.FingerprintDumpDir = filepath.Join(datadir, "fingerprint_dumps")
	if err := os.MkdirAll(r.AppsecRuntime.FingerprintDumpDir, 0o700); err != nil {
		r.logger.Warnf("could not create fingerprint dump dir %q: %s; DumpFingerprint() will be a no-op", r.AppsecRuntime.FingerprintDumpDir, err)
		r.AppsecRuntime.FingerprintDumpDir = ""
	} else if err := os.Chmod(r.AppsecRuntime.FingerprintDumpDir, 0o700); err != nil {
		r.logger.Warnf("could not chmod fingerprint dump dir %q to 0700: %s", r.AppsecRuntime.FingerprintDumpDir, err)
	}

	return nil
}

// InitOutOfBand prepares the runner to evaluate the requests queued by the in-band runners.
func (r *AppsecRunner) InitOutOfBand(datadir string) error {
	var err error

	rt := r.AppsecRuntime

	r.AppsecOutbandEngine, err = r.newEngine(datadir, "outband", rt.OutOfBandRules, rt.Config.OutOfBandOptions, rt.DisabledOutOfBandRulesTags, rt.DisabledOutOfBandRuleIds)

	return err
}

func (r *AppsecRunner) processRequest(ctx context.Context, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) error {
	var in *corazatypes.Interruption
	var err error

	if state.Tx.IsRuleEngineOff() {
		r.logger.Debugf("rule engine is off, skipping")
		return nil
	}

	defer func() {
		// We don't close the transaction here, as it would reset coraza internal state and break variable tracking.
		err := r.AppsecRuntime.ProcessPostEvalRules(ctx, state, request)
		if err != nil {
			r.logger.Errorf("unable to process PostEval rules: %s", err)
		}
	}()

	//pre eval (expr) rules
	err = r.AppsecRuntime.ProcessPreEvalRules(ctx, state, request)
	if err != nil {
		r.logger.Errorf("unable to process PreEval rules: %s", err)
		//FIXME: should we abort here ?
	}

	// User has requested valid challenge, but we did not find a valid cookie
	// Immediately return, everything has been set already
	if state.RequireChallenge {
		r.logger.Debug("serving challenge")
		return nil
	}

	if outcome := state.Outcome(request); outcome != nil {
		r.logger.Debugf("pre_eval returned %s (%s), skipping WAF evaluation", outcome.Action, outcome.Reason)
		return nil
	}

	if perr := state.DisallowedProtocolError(request); perr != nil {
		r.dropProtocolError(state, request, perr)
		return nil
	}

	if request.BodySizeExceeded {
		// DisableBodyInspection in pre_eval also opts out of the size-exceeded drop:
		// the operator has explicitly accepted that this request's body will not be
		// processed, so there is nothing to protect the WAF from.
		if !state.DisableBodyInspection {
			r.logger.Warnf("request body exceeded maximum allowed size, dropping request")
			if err = r.AppsecRuntime.DropRequest(state, request, "request body exceeded maximum allowed size"); err != nil {
				r.logger.Errorf("unable to drop request: %s", err)
			}
			return nil
		}
		r.logger.Debugf("request body exceeded maximum allowed size but body inspection is disabled, allowing request")
	}

	defer func() {
		state.Tx.ProcessLogging()
		// We don't close the transaction here, as it would reset coraza internal state and break variable tracking.
	}()

	state.Tx.ProcessConnection(request.ClientIP, 0, "", 0)

	// ProcessURI already extracts ARGS_GET from the query string.
	state.Tx.ProcessURI(request.URI, request.Method, request.Proto)

	// Before phase 1, so no rule runs on a truncated ARGS_GET.
	if r.dropOnProtocolError(state, request, uriProtocolErrors) {
		return nil
	}

	for k, vr := range request.Headers {
		for _, v := range vr {
			state.Tx.AddRequestHeader(k, v)
		}
	}

	if request.ClientHost != "" {
		state.Tx.AddRequestHeader("Host", request.ClientHost)
		state.Tx.SetServerName(request.ClientHost)
	}

	if request.TransferEncoding != nil {
		state.Tx.AddRequestHeader("Transfer-Encoding", request.TransferEncoding[0])
	}

	in = state.Tx.ProcessRequestHeaders()

	if in != nil {
		r.logger.Infof("inband rules matched for headers : %s", in.Action)
		return nil
	}

	if state.DisableBodyInspection {
		r.logger.Debugf("body inspection is disabled for this request, skipping body write")
	} else {
		if request.BodyTruncated {
			r.logger.Warnf("request body was truncated to %d bytes (partial mode)", len(request.Body))
		}

		if len(request.Body) > 0 {
			in, _, err = state.Tx.WriteRequestBody(request.Body)
			if err != nil {
				r.logger.Warnf("unable to write request body: %s", err)
			} else if in != nil {
				return nil
			}
		}
	}

	in, err = state.Tx.ProcessRequestBody()
	if err != nil {
		r.logger.Warnf("unable to process request body: %s", err)
	}

	if in != nil {
		r.logger.Debugf("rules matched for body : %d", in.RuleID)
		return nil
	}

	r.dropOnProtocolError(state, request, bodyProtocolErrors)

	return nil
}

func (r *AppsecRunner) dropProtocolError(state *appsec.AppsecRequestState, request *appsec.ParsedRequest, perr *appsec.ProtocolError) {
	r.logger.Warnf("protocol error %s (%s), dropping request", perr.Kind, perr.Detail)

	if err := r.AppsecRuntime.DropRequest(state, request, "protocol error: "+string(perr.Kind)); err != nil {
		r.logger.Errorf("unable to drop request: %s", err)
	}
}

// protocolErrorDetector reports a protocol error coraza ran into while reading the request, after
// which rules would not see all of it, or nil.
type protocolErrorDetector func(plugintypes.TransactionVariables) *appsec.ProtocolError

// uriProtocolErrors are checked once coraza has read the URI, before phase 1.
var uriProtocolErrors = []protocolErrorDetector{
	tooManyArgs,
}

// bodyProtocolErrors are checked once coraza has read the body. It truncates ARGS_POST and parses
// the body in the same call that runs phase 2, so they can only be checked after it.
var bodyProtocolErrors = []protocolErrorDetector{
	tooManyArgs,
	jsonTooComplex,
	invalidMultipart,
}

// dropOnProtocolError drops the request on the first error the detectors find that pre_eval did
// not allow. It reports whether the request was dropped.
func (r *AppsecRunner) dropOnProtocolError(state *appsec.AppsecRequestState, request *appsec.ParsedRequest, detectors []protocolErrorDetector) bool {
	vars := state.Tx.Variables()
	for _, detect := range detectors {
		if perr := detect(vars); perr != nil && !state.AllowedProtocolErrors[perr.Kind] {
			r.dropProtocolError(state, request, perr)
			return true
		}
	}

	return false
}

// tooManyArgs: coraza discarded arguments over SecArgumentsLimit.
func tooManyArgs(vars plugintypes.TransactionVariables) *appsec.ProtocolError {
	if vars.ArgumentsLimitReached().Get() != "1" {
		return nil
	}

	return &appsec.ProtocolError{
		Kind:   appsec.ProtocolErrorTooManyArgs,
		Detail: "arguments over SecArgumentsLimit were not inspected",
	}
}

// jsonTooComplexErrors are the JSON body processor errors after which it stops reading the body.
var jsonTooComplexErrors = []string{
	"flattened form exceeds the ",
	"max recursion reached while reading json object",
}

// jsonTooComplex: coraza stopped reading a JSON body because it was too deep or too large once
// flattened.
func jsonTooComplex(vars plugintypes.TransactionVariables) *appsec.ProtocolError {
	if vars.RequestBodyError().Get() != "1" {
		return nil
	}

	// REQBODY_ERROR_MSG is "<body processor>: <error>".
	processor, msg, _ := strings.Cut(vars.RequestBodyErrorMsg().Get(), ": ")
	if !strings.EqualFold(processor, "json") ||
		!slices.ContainsFunc(jsonTooComplexErrors, func(e string) bool { return strings.HasPrefix(msg, e) }) {
		return nil
	}

	return &appsec.ProtocolError{Kind: appsec.ProtocolErrorJSONTooComplex, Detail: msg}
}

// invalidMultipart: coraza found a multipart body malformed. It stops at the first bad part, so
// the parts after it were never inspected; the other malformations it flags are ones a backend
// may parse differently.
func invalidMultipart(vars plugintypes.TransactionVariables) *appsec.ProtocolError {
	if vars.MultipartStrictError().Get() != "1" {
		return nil
	}

	detail := "malformed multipart body"
	if vars.RequestBodyError().Get() == "1" {
		detail = vars.RequestBodyErrorMsg().Get()
	}

	return &appsec.ProtocolError{Kind: appsec.ProtocolErrorInvalidMultipart, Detail: detail}
}

func (r *AppsecRunner) ProcessInBandRules(ctx context.Context, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) error {
	tx := appsec.NewExtendedTransaction(r.AppsecInbandEngine, request.UUID)
	state.Tx = tx
	// Even if we have no inband rules, we might have pre-eval, post-eval or on_challenge hooks to process
	if len(r.AppsecRuntime.InBandRules) == 0 &&
		len(r.AppsecRuntime.CommonHooks.PreEval) == 0 &&
		len(r.AppsecRuntime.InBandHooks.PreEval) == 0 &&
		len(r.AppsecRuntime.CommonHooks.PostEval) == 0 &&
		len(r.AppsecRuntime.InBandHooks.PostEval) == 0 &&
		len(r.AppsecRuntime.CompiledOnChallenge) == 0 &&
		r.AppsecRuntime.ChallengeRuntime == nil {
		return nil
	}

	// on_challenge runs before any WAF work: it serves PoW infrastructure paths,
	// validates submissions, and populates state.Fingerprint from the cookie.
	if err := r.AppsecRuntime.ProcessOnChallengeRules(ctx, state, request); err != nil {
		r.logger.Errorf("unable to process OnChallenge rules: %s", err)
	}

	// Infrastructure paths (PoW worker, challenge submit) already set up the
	// full response — skip pre_eval, WAF evaluation and post_eval entirely.
	if state.RequireChallenge {
		r.logger.Debugf("challenge response set by on_challenge, skipping WAF evaluation")
		return nil
	}

	if outcome := state.Outcome(request); outcome != nil {
		r.logger.Debugf("on_challenge returned %s (%s), skipping WAF evaluation", outcome.Action, outcome.Reason)
		return nil
	}

	err := r.processRequest(ctx, state, request)
	return err
}

func (r *AppsecRunner) ProcessOutOfBandRules(ctx context.Context, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) error {
	tx := appsec.NewExtendedTransaction(r.AppsecOutbandEngine, request.UUID)
	state.Tx = tx
	if !r.hasOutOfBandWork() {
		return nil
	}
	err := r.processRequest(ctx, state, request)
	return err
}

func (r *AppsecRunner) handleInBandInterrupt(ctx context.Context, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) {
	//create the associated event for crowdsec itself
	evt, err := appsec.EventFromRequest(request, r.Labels, state.Tx.ID())
	if err != nil {
		//let's not interrupt the pipeline for this
		r.logger.Errorf("unable to create event from request : %s", err)
	}
	r.AccumulateTxToEvent(&evt, state, request)

	interrupt := state.Tx.Interruption()
	dropInfo := state.DropInfo(request)

	if interrupt == nil && dropInfo == nil {
		return
	}

	if interrupt != nil {
		r.logger.Debugf("inband rules matched : %d", interrupt.RuleID)
	} else if dropInfo != nil {
		r.logger.Debugf("inband drop helper triggered: %s", dropInfo.Reason)
		interrupt = dropInfo.Interruption
	}

	state.Response.InBandInterrupt = true
	state.Response.BouncerHTTPResponseCode = r.AppsecRuntime.Config.BouncerBlockedHTTPCode
	state.Response.UserHTTPResponseCode = r.AppsecRuntime.Config.UserBlockedHTTPCode
	state.Response.Action = r.AppsecRuntime.DefaultRemediation
	state.ApplyPendingResponse()

	state.Response.Action = remediationFor(state.Response.Action, interrupt, r.AppsecRuntime.RemediationById, r.AppsecRuntime.RemediationByTag)
	state.Response.Action = remediationFor(state.Response.Action, interrupt, state.RemediationByID, state.RemediationByTag)

	if dropInfo != nil && dropInfo.Reason != "" {
		evt.Meta["appsec_drop_reason"] = dropInfo.Reason
	}

	err = r.AppsecRuntime.ProcessOnMatchRules(ctx, state, request, evt)
	if err != nil {
		r.logger.Errorf("unable to process OnMatch rules: %s", err)
		return
	}

	r.emitMatch(&evt, state, request)
}

// remediationFor returns the action set for the interrupting rule's ID or tags, or action if none is.
func remediationFor(action string, interrupt *corazatypes.Interruption, byID map[int]string, byTag map[string]string) string {
	if remediation, ok := byID[interrupt.RuleID]; ok {
		action = remediation
	}

	for tag, remediation := range byTag {
		if slices.Contains(interrupt.Tags, tag) {
			action = remediation
		}
	}

	return action
}

// emitMatch runs after on_match so hook-published values make it onto the event.
func (r *AppsecRunner) emitMatch(evt *pipeline.Event, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) {
	appsec.StampHookVars(evt, state)

	var overflow *pipeline.Event

	if state.Response.SendAlert {
		appsecOvlfw, err := AppsecEventGeneration(*evt, request.HTTPRequest)
		if err != nil {
			// Deliberately drops the log event too, as it always has.
			r.logger.Errorf("unable to generate appsec event : %s", err)
			return
		}

		overflow = appsecOvlfw
	}

	if !state.Response.SendEvent {
		evt = nil
	}

	r.AppsecRuntime.EmitAlertAndEvent(overflow, evt)
}

func (r *AppsecRunner) handleOutBandInterrupt(ctx context.Context, state *appsec.AppsecRequestState, request *appsec.ParsedRequest) {
	evt, err := appsec.EventFromRequest(request, r.Labels, state.Tx.ID())
	if err != nil {
		//let's not interrupt the pipeline for this
		r.logger.Errorf("unable to create event from request : %s", err)
	}
	r.AccumulateTxToEvent(&evt, state, request)
	interrupt := state.Tx.Interruption()
	dropInfo := state.DropInfo(request)
	if interrupt == nil && dropInfo == nil {
		return
	}
	if interrupt == nil && dropInfo != nil {
		interrupt = dropInfo.Interruption
	}

	if dropInfo != nil {
		r.logger.Debugf("out-of-band drop helper triggered: %s", dropInfo.Reason)
	} else {
		r.logger.Debugf("outband rules matched : %d", interrupt.RuleID)
	}

	state.Response.OutOfBandInterrupt = true
	state.ApplyPendingResponse()

	if dropInfo != nil && dropInfo.Reason != "" {
		if evt.Meta == nil {
			evt.Meta = map[string]string{}
		}
		evt.Meta["appsec_drop_reason"] = dropInfo.Reason
	}

	err = r.AppsecRuntime.ProcessOnMatchRules(ctx, state, request, evt)
	if err != nil {
		r.logger.Errorf("unable to process OnMatch rules: %s", err)
		return
	}

	r.emitMatch(&evt, state, request)
}

// outOfBandJob is handed from an in-band runner to an out-of-band runner once
// the bouncer has its response; the in-band runner doesn't touch it afterwards.
type outOfBandJob struct {
	state   *appsec.AppsecRequestState
	request *appsec.ParsedRequest
	// inBandElapsed feeds the global histogram, which excludes time spent queued.
	inBandElapsed time.Duration
}

func (r *AppsecRunner) hasOutOfBandWork() bool {
	return len(r.AppsecRuntime.OutOfBandRules) > 0 ||
		len(r.AppsecRuntime.CommonHooks.PreEval) > 0 ||
		len(r.AppsecRuntime.OutOfBandHooks.PreEval) > 0 ||
		len(r.AppsecRuntime.CommonHooks.PostEval) > 0 ||
		len(r.AppsecRuntime.OutOfBandHooks.PostEval) > 0
}

func (r *AppsecRunner) verifyWebBotAuth(state *appsec.AppsecRequestState, request *appsec.ParsedRequest, logger *log.Entry) {
	if r.botAuth == nil {
		return
	}

	res := r.botAuth.Verify(&webbotauth.RequestView{
		Method:        request.Method,
		Authority:     request.Host,
		RequestTarget: request.URI,
		Header:        request.Headers,
		Body:          request.ReceivedBody,
		BodyComplete:  !request.ReceivedPartial,
	}, time.Now())

	state.WebBotAuth = res

	if res.Status == webbotauth.StatusNone {
		return
	}

	metrics.AppsecWebBotAuth.With(prometheus.Labels{"appsec_engine": request.AppsecEngine, "status": res.Status, "reason": res.Reason}).Inc()

	for _, name := range res.Names {
		metrics.AppsecWebBotAuthBot.With(prometheus.Labels{"appsec_engine": request.AppsecEngine, "name": name}).Inc()
	}

	// Debug only: the client chooses Signature-Agent.
	logger.Debugf("web bot auth: %s %s (names %v, signature-agent %q)", res.Status, res.Reason, res.Names, request.Headers.Get("Signature-Agent"))
}

// handleRequest runs the in-band phase and answers the bouncer. It returns the
// out-of-band work left for this request, or nil if there is none.
func (r *AppsecRunner) handleRequest(ctx context.Context, request *appsec.ParsedRequest) *outOfBandJob {
	state := r.AppsecRuntime.NewRequestState()
	state.Logger = r.AppsecRuntime.Logger.WithField("request_uuid", request.UUID)
	logger := r.logger.WithField("request_uuid", request.UUID)
	logger.Debug("Request received in runner")
	r.AppsecRuntime.ClearResponse(&state)

	// Allowlisted IPs bypass every form of appsec processing (in-band rules,
	// hooks, challenge issuance, on_challenge cookie validation, out-of-band
	// rules). We send the default pass response straight back to the bouncer.
	if r.appsecAllowlistsClient != nil {
		if allowed, reason := r.appsecAllowlistsClient.IsAllowlisted(request.ClientIP); allowed {
			logger.Infof("%s is allowlisted by %s, skipping WAF processing", request.ClientIP, reason)
			// No Clone() needed (unlike the in-band send below): we return
			// immediately, so no out-of-band phase races this response.
			request.ResponseChannel <- state.Response
			return nil
		}
	}

	// Before any hook reads web_bot_auth.
	r.verifyWebBotAuth(&state, request, logger)

	request.IsInBand = true
	request.IsOutBand = false

	//to measure the time spent in the Application Security Engine for InBand rules
	startInBandParsing := time.Now()

	state.CurrentPhase = appsec.PhaseInBand

	//inband appsec rules
	err := r.ProcessInBandRules(ctx, &state, request)
	if err != nil {
		logger.Errorf("unable to process InBand rules: %s", err)
		err = state.Tx.Close()
		if err != nil {
			logger.Errorf("unable to close inband transaction: %s", err)
		}
		return nil
	}

	// time spent to process in band rules
	inBandParsingElapsed := time.Since(startInBandParsing)
	metrics.AppsecInbandParsingHistogram.With(prometheus.Labels{"source": request.RemoteAddrNormalized, "appsec_engine": request.AppsecEngine}).Observe(inBandParsingElapsed.Seconds())

	if state.Tx.IsInterrupted() || state.DropInfo(request) != nil {
		r.handleInBandInterrupt(ctx, &state, request)
	}

	err = state.Tx.Close()
	if err != nil {
		r.logger.Errorf("unable to close inband transaction: %s", err)
	}

	// Clone as the out-of-band phase might mutate the response
	request.ResponseChannel <- state.Response.Clone()

	// A served challenge means the request never reaches the backend: nothing to evaluate out-of-band.
	if state.RequireChallenge || !r.hasOutOfBandWork() {
		globalParsingElapsed := time.Since(startInBandParsing)
		metrics.AppsecGlobalParsingHistogram.With(prometheus.Labels{"source": request.RemoteAddrNormalized, "appsec_engine": request.AppsecEngine}).Observe(globalParsingElapsed.Seconds())
		return nil
	}

	return &outOfBandJob{state: &state, request: request, inBandElapsed: inBandParsingElapsed}
}

// queueOutOfBand never blocks: under load, out-of-band evaluation is dropped
// rather than delaying the next in-band request.
func (r *AppsecRunner) queueOutOfBand(job *outOfBandJob) {
	select {
	case r.outOfBandChan <- job:
		return
	default:
	}

	metrics.AppsecOutOfBandDropped.With(prometheus.Labels{"source": job.request.RemoteAddrNormalized, "appsec_engine": job.request.AppsecEngine}).Inc()

	r.droppedSinceWarn++
	if time.Since(r.lastDropWarn) < outOfBandDropWarnInterval {
		return
	}

	r.logger.Warnf("out-of-band queue is full, skipped out-of-band evaluation of %d requests", r.droppedSinceWarn)
	r.droppedSinceWarn = 0
	r.lastDropWarn = time.Now()
}

func (r *AppsecRunner) handleOutOfBand(ctx context.Context, job *outOfBandJob) {
	state, request := job.state, job.request
	logger := r.logger.WithField("request_uuid", request.UUID)

	// Challenge remediation is intentionally a no-op for OOB matches: the inband
	// response has already been sent to the visitor at this point, so there is
	// nothing left to challenge. OOB matches still feed alerts/events.
	// (captcha gets the same treatment for the same reason.)

	request.IsInBand = false
	request.IsOutBand = true
	state.Response.SendAlert = false
	state.Response.SendEvent = true
	state.CurrentPhase = appsec.PhaseOutOfBand

	startOutOfBandParsing := time.Now()

	err := r.ProcessOutOfBandRules(ctx, state, request)
	if err != nil {
		logger.Errorf("unable to process OutOfBand rules: %s", err)
		err = state.Tx.Close()
		if err != nil {
			logger.Errorf("unable to close outband transaction: %s", err)
		}
		return
	}

	outOfBandParsingElapsed := time.Since(startOutOfBandParsing)
	metrics.AppsecOutbandParsingHistogram.With(prometheus.Labels{"source": request.RemoteAddrNormalized, "appsec_engine": request.AppsecEngine}).Observe(outOfBandParsingElapsed.Seconds())
	if state.Tx.IsInterrupted() || state.DropInfo(request) != nil {
		r.handleOutBandInterrupt(ctx, state, request)
	}
	err = state.Tx.Close()
	if err != nil {
		r.logger.Errorf("unable to close outband transaction: %s", err)
	}
	// time spent to process inband AND out of band rules
	globalParsingElapsed := job.inBandElapsed + outOfBandParsingElapsed
	metrics.AppsecGlobalParsingHistogram.With(prometheus.Labels{"source": request.RemoteAddrNormalized, "appsec_engine": request.AppsecEngine}).Observe(globalParsingElapsed.Seconds())
}

// closeEngine releases the resources cached by a coraza engine. Compiled
// regexes and operators are memoized process-wide and only freed on Close, so
// skipping it leaks them for every engine we build across reloads.
func (r *AppsecRunner) closeEngine(band string, engine coraza.WAF) {
	// coraza.WAF doesn't expose Close, but the type NewWAF returns does.
	closer, ok := engine.(io.Closer)
	if !ok {
		return
	}

	if err := closer.Close(); err != nil {
		r.logger.Errorf("Error closing %s engine: %s", band, err)
	}
}

// Close releases the runner's engines. Safe to call once its run loop has
// stopped: the engines are only ever used from that goroutine.
func (r *AppsecRunner) Close() {
	r.closeEngine("inband", r.AppsecInbandEngine)
	r.closeEngine("outband", r.AppsecOutbandEngine)
}

func (r *AppsecRunner) Run(ctx context.Context, t *tomb.Tomb) error {
	defer r.Close()

	r.logger.Infof("Appsec Runner ready to process event")
	for {
		select {
		case <-t.Dying():
			r.logger.Infof("Appsec Runner is dying")
			return nil
		case request := <-r.inChan:
			if job := r.handleRequest(ctx, &request); job != nil {
				r.queueOutOfBand(job)
			}
		}
	}
}

func (r *AppsecRunner) RunOutOfBand(ctx context.Context, t *tomb.Tomb) error {
	defer r.Close()

	r.logger.Infof("Appsec out-of-band runner ready to process event")
	for {
		select {
		case <-t.Dying():
			r.logger.Infof("Appsec out-of-band runner is dying")
			return nil
		case job := <-r.outOfBandChan:
			r.handleOutOfBand(ctx, job)
		}
	}
}
