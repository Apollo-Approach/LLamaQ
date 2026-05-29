package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/queue"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// StartWorker spins up the background worker that processes all requests in the SQLite Queue asynchronously.
func (p *Proxy) StartWorker(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.logger.Info("async background queue worker started")

		// Poll interval set to 100ms. Since we pull sequential queries, 
		// if the queue is empty this spins minimally. 
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				p.logger.Info("stopping background queue worker (graceful shutdown)")
				return
			case <-ticker.C:
				entry, err := p.queue.Dequeue(ctx)
				if err != nil {
					p.logger.Error("queue worker dequeue failed", "error", err)
					time.Sleep(1 * time.Second) // backoff
					continue
				}
				if entry == nil {
					continue // Queue is empty
				}
				
				// Process payload synchronously against Ollama. 
				// By sequentially processing, we prevent LlamaQ from overwhelming the backend, 
				// allowing it to gracefully act as a load-leveling backpressure valve.
				p.processAsyncEntry(ctx, entry)
			}
		}
	}()
}

func (p *Proxy) processAsyncEntry(ctx context.Context, entry *types.QueueEntry) {
	p.logger.Debug("worker processing queued request", "request_id", entry.RequestID)

	// In async, streaming is always forced OFF so we receive one consolidated JSON response payload to persist.
	bodyBytes, err := queue.GzipDecompress(entry.Body)
	if err != nil {
		p.queue.Fail(entry.RequestID, "failed to decompress internal queue body: "+err.Error())
		p.logger.Error("worker compression failure", "error", err, "request_id", entry.RequestID)
		return
	}

	// Forge isolated HTTP Request for Ollama via Proxy's initialized client
	req, err := http.NewRequestWithContext(ctx, entry.Method, p.cfg.Ollama.Address+entry.Path, bytes.NewReader(bodyBytes))
	if err != nil {
		p.queue.Fail(entry.RequestID, "failed to construct backend request: "+err.Error())
		return
	}
	
	// Add required HTTP headers
	req.Header.Set("Content-Type", "application/json")
	// Ollama generates a huge body; ensure no unwanted compression mismatches.
	req.Header.Set("Accept-Encoding", "identity")

	// Trigger Ollama
	resp, err := p.ollamaClient.Do(req)
	if err != nil {
		// If LlamaQ is forcefully shutting down mid-inference
		if ctx.Err() != nil {
			p.auditLog.LogClientDisconnect(entry.RequestID, entry.ClientID)
			p.queue.Fail(entry.RequestID, "gateway server shut down during generation")
			return
		}
		p.logger.Error("worker ollama request failed", "error", err, "request_id", entry.RequestID)
		p.queue.Fail(entry.RequestID, "Ollama connection failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		p.queue.Fail(entry.RequestID, "Failed to completely read backend response: "+err.Error())
		return
	}

	// ── Exit Door / Egress Canary Validation ───────────────────────────────
	// Verify that the requested payload canary matches. 
	// If it fails, generating an Agentic Compromise, we intercept the flow explicitly.
	if entry.CanaryMap != "" {
		canaryVerdict, cleanedResp := p.canaryValidator.ValidateResponse(entry.CanaryMap, respBody)
		if canaryVerdict != nil && canaryVerdict.Action >= types.ActionTarpit {
			// AGENTIC COMPROMISE: Log and completely rewrite the SQL Completion buffer with fake Tarpit Data.
			p.auditLog.LogCanaryViolation(entry.RequestID, entry.ClientID, canaryVerdict.Detail, "")
			
			// Because we are disconnected from an HTTP ResponseWriter, we command the tarpit
			// to generate serialized JSON natively inside memory.
			tarpitPayload := p.tarpit.GenerateFakeResponseBytes(entry.Path, canaryVerdict)
			
			// We save the tarpit data as a "COMPLETED" response. This completely prevents 
			// the attacking agent downstream from detecting it was quarantined during polling.
			completeErr := p.queue.Complete(entry.RequestID, tarpitPayload)
			if completeErr != nil {
				p.logger.Error("failed to persist tarpit response back to queue", "error", completeErr)
			}
			return
		}
		if cleanedResp != nil {
			// Save the variant that safely stripped all canary suffix remnants
			respBody = cleanedResp
		}
	}

	// Save the successful result to SQLite
	completeErr := p.queue.Complete(entry.RequestID, respBody)
	if completeErr != nil {
		p.logger.Error("failed to persist completed response back to queue", "error", completeErr)
		return
	}
	
	p.logger.Debug("worker successfully completed request", "request_id", entry.RequestID)
}
