//go:build retention_drill

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type c09RunBinding struct {
	CandidateSHA string `json:"candidate_sha"`
	SourceTree   string `json:"source_tree"`
	RunUUID      string `json:"run_uuid"`
	ManifestSHA  string `json:"payload_manifest_sha256"`
	BinarySHA    string `json:"binary_sha256"`
	Guest        string `json:"guest_hostname"`
}

var c09RunUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var c09GitID = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Read the verified read-only guest payload, then hash the process image, not
// an argv path or the binary digest claimed in the outer guest record.
func c09ReceiptBinding(root string) (c09RunBinding, error) {
	const payload = "/mnt/rgw-payload"
	source, err := os.ReadFile(filepath.Join(payload, "source.txt"))
	if err != nil {
		return c09RunBinding{}, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(source), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || fields[key] != "" || value == "" {
			return c09RunBinding{}, fmt.Errorf("invalid C09 staged source record")
		}
		fields[key] = value
	}
	guest, err := os.Hostname()
	if err != nil {
		return c09RunBinding{}, err
	}
	result := c09RunBinding{CandidateSHA: fields["repo_head"], SourceTree: fields["repo_tree"], RunUUID: fields["run_uuid"], Guest: guest}
	short := strings.ReplaceAll(result.RunUUID, "-", "")
	if !c09RunUUID.MatchString(result.RunUUID) || !c09GitID.MatchString(result.CandidateSHA) || !c09GitID.MatchString(result.SourceTree) ||
		result.CandidateSHA != os.Getenv("C09_REPO_HEAD") || fields["payload_source"] != "git-archive:"+result.CandidateSHA ||
		result.RunUUID != os.Getenv("C09_RUN_UUID") || short[:16] != os.Getenv("C04_RUN") ||
		guest == "" || fields["guest_container_name"] != "c09-run-"+short {
		return c09RunBinding{}, fmt.Errorf("C09 source, run or guest identity mismatch")
	}
	manifest, err := os.ReadFile(filepath.Join(payload, "MANIFEST.sha256"))
	if err != nil {
		return c09RunBinding{}, err
	}
	result.ManifestSHA = fmt.Sprintf("%x", sha256.Sum256(manifest))
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return c09RunBinding{}, err
	}
	defer binary.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, binary); err != nil {
		return c09RunBinding{}, err
	}
	result.BinarySHA = fmt.Sprintf("%x", hash.Sum(nil))
	members := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if !ok || members[name] != "" {
			return c09RunBinding{}, fmt.Errorf("invalid C09 guest payload manifest")
		}
		members[name] = digest
	}
	outerBytes, err := os.ReadFile(filepath.Join(filepath.Dir(root), "binary-binding.json"))
	if err != nil {
		return c09RunBinding{}, err
	}
	var outer struct {
		Candidate string `json:"repo_head"`
		Source    string `json:"repo_tree"`
		Manifest  string `json:"manifest_sha256"`
		Binary    string `json:"c09_pilot_test_sha256"`
		Run       string `json:"run_uuid"`
		Guest     string `json:"guest_hostname"`
	}
	if err := json.Unmarshal(outerBytes, &outer); err != nil {
		return c09RunBinding{}, err
	}
	if members["c09-pilot.test"] != result.BinarySHA || members["source.txt"] != fmt.Sprintf("%x", sha256.Sum256(source)) ||
		outer.Candidate != result.CandidateSHA || outer.Source != result.SourceTree || outer.Manifest != result.ManifestSHA ||
		outer.Binary != result.BinarySHA || outer.Run != result.RunUUID || outer.Guest != result.Guest {
		return c09RunBinding{}, fmt.Errorf("C09 candidate, payload and process image binding mismatch")
	}
	return result, nil
}
