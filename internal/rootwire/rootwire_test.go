package rootwire

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/borte/internal/issuer"
	"github.com/denyfirst/borte/internal/notice"
)

var (
	key   = bytes.Repeat([]byte{7}, 32)
	seed  = strings.Repeat("A", 32)
	dev   = netip.MustParseAddr("10.77.0.10")
	terms = "https://letsencrypt.org/documents/LE-SA-v1.5-February-24-2025.pdf"
	dir   = "https://acme-v02.api.letsencrypt.org/directory"
	sum   = bytes.Repeat([]byte{9}, 32)
	logs  = "10.20.1.50:6514,logs.example.org,name,logs.example.org"
)

func requests() map[string]Request {
	return map[string]Request{
		"add here":    {Verb: AdminAdd, Name: "Leyla", Device: dev, Key: key, PSK: true, Seed: seed, Code: "123456"},
		"add remote":  {Verb: AdminAdd, Name: "Leyla", Device: dev, Key: key, Seed: seed, Code: "123456"},
		"list":        {Verb: AdminList},
		"remove":      {Verb: AdminRemove, Name: "Leyla"},
		"undo":        {Verb: AdminRemove, Name: "Leyla", Revoke: true},
		"codes":       {Verb: AdminCodes, Name: "Leyla"},
		"terms":       {Verb: CertTerms},
		"order":       {Verb: CertOrder, Terms: terms, Directory: dir},
		"by hand":     {Verb: CertOrder, Terms: terms, Directory: dir, Hand: true},
		"the record":  {Verb: CertHand, Terms: terms, Directory: dir},
		"forget":      {Verb: CertForget},
		"places own":  {Verb: CertPlacesOwn},
		"store copy":  {Verb: StoreCopy},
		"new code":    {Verb: BackupNote, Note: NoteCode},
		"made":        {Verb: BackupNote, Note: NoteMade, Bytes: 190_400},
		"day's made":  {Verb: BackupNote, Note: NoteMade, Bytes: 1, Daily: true},
		"not made":    {Verb: BackupNote, Note: NoteFailed, Why: "the disk is full"},
		"day's not":   {Verb: BackupNote, Note: NoteFailed, Why: "the disk is full", Daily: true},
		"daily on":    {Verb: BackupNote, Note: NoteDailyOn},
		"daily off":   {Verb: BackupNote, Note: NoteDailyOff},
		"notices on":  {Verb: NoticeNote, Note: NoteNoticesOn, Channel: notice.Telegram, Name: "IT on call"},
		"notices off": {Verb: NoticeNote, Note: NoteNoticesOff, Channel: notice.Mail},
		"check":       {Verb: DeviceCheck},
		"check one":   {Verb: DeviceCheck, Device: dev},
		"the copy":    {Verb: AuditCopy},
		"copy to":     {Verb: AuditCopy, Note: NoteCopyTo},
		"copy back":   {Verb: AuditCopy, Note: NoteCopyBack},
		"copy off":    {Verb: AuditCopy, Note: NoteCopyOff},
		"ceiling":     {Verb: CeilingTry, Ceiling: "borte-ceiling v1\nallow 10.20.0.0/16 tcp 22,443\n"},
	}
}

// record is the n-th certificate's, as it stands.
func record(n int, seen issuer.Seen) issuer.Hand {
	return issuer.Hand{At: issuer.Place{Name: "_acme-challenge.gate.example.org", Zone: "example.org"}, Servers: []string{"ns1.example.net"},
		Value: strings.Repeat(string(rune('a'+n)), 42) + "A", Until: time.Unix(1_800_000_000, 0).UTC(), Seen: seen}
}

var elsewhere, twoLines = func() (a, b issuer.Hand) {
	a, b = record(2, 1), record(1, 1)
	a.At.Name, b.Value = "_acme-challenge.x.example.org", strings.Repeat("a", 41)+"\nA"
	return a, b
}()

func codes(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("7KQ4-M2XD-P9T%c", 'A'+i)
	}
	return out
}

func TestRequestsTravelInTheirOneForm(t *testing.T) {
	for name, r := range requests() {
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := DecodeRequest(b)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("%s: read back %+v, %v", name, back, err)
		}
	}
}

// A field the verb does not use, or a value out of shape, is refused both
// when writing and when reading.
func TestARequestOutOfShapeIsRefused(t *testing.T) {
	add := requests()["add here"]
	bad := map[string]Request{
		"no ceiling":             {Verb: CeilingTry},
		"half a ceiling":         {Verb: CeilingTry, Ceiling: "borte-ceiling v1\nallow 10.20.0.0/16 tcp"},
		"a ceiling of the gate":  {Verb: CeilingTry, Ceiling: "borte-ceiling v1\nallow 127.0.0.0/8 tcp 22\n"},
		"a ceiling with a name":  {Verb: CeilingTry, Ceiling: "borte-ceiling v1\n", Name: "Leyla"},
		"list with a ceiling":    {Verb: AdminList, Ceiling: "borte-ceiling v1\n"},
		"a ceiling too long":     {Verb: CeilingTry, Ceiling: "borte-ceiling v1\n" + strings.Repeat("# the office\n", MaxMessage/12)},
		"copy with a name":       {Verb: StoreCopy, Name: "Leyla"},
		"copy with a note":       {Verb: StoreCopy, Note: NoteMade},
		"list with a note":       {Verb: AdminList, Note: NoteMade},
		"note of nothing":        {Verb: BackupNote},
		"note of its own":        {Verb: BackupNote, Note: "restored"},
		"note with a name":       {Verb: BackupNote, Note: NoteMade, Bytes: 1, Name: "Leyla"},
		"made with a why":        {Verb: BackupNote, Note: NoteMade, Bytes: 1, Why: "the disk is full"},
		"made of nothing":        {Verb: BackupNote, Note: NoteMade},
		"made of less":           {Verb: BackupNote, Note: NoteMade, Bytes: -1},
		"not made, with a size":  {Verb: BackupNote, Note: NoteFailed, Why: "the disk is full", Bytes: 1},
		"code of the day":        {Verb: BackupNote, Note: NoteCode, Daily: true},
		"daily on, with a size":  {Verb: BackupNote, Note: NoteDailyOn, Bytes: 1},
		"daily off, with a why":  {Verb: BackupNote, Note: NoteDailyOff, Why: "no"},
		"daily on, of the day":   {Verb: BackupNote, Note: NoteDailyOn, Daily: true},
		"copy of the day":        {Verb: StoreCopy, Daily: true},
		"list with a size":       {Verb: AdminList, Bytes: 1},
		"code with a why":        {Verb: BackupNote, Note: NoteCode, Why: "the disk is full"},
		"backup of a channel":    {Verb: BackupNote, Note: NoteCode, Channel: notice.Mail},
		"backup's, notices on":   {Verb: BackupNote, Note: NoteNoticesOff, Channel: notice.Mail},
		"notices, of a backup":   {Verb: NoticeNote, Note: NoteDailyOff, Channel: notice.Mail},
		"notices with no word":   {Verb: NoticeNote, Channel: notice.Mail},
		"on by no channel":       {Verb: NoticeNote, Note: NoteNoticesOn, Name: "IT on call"},
		"on by a third channel":  {Verb: NoticeNote, Note: NoteNoticesOn, Channel: 3, Name: "IT on call"},
		"on, to nowhere":         {Verb: NoticeNote, Note: NoteNoticesOn, Channel: notice.Mail},
		"on, to two lines":       {Verb: NoticeNote, Note: NoteNoticesOn, Channel: notice.Mail, Name: "it\nx"},
		"on, to a long name":     {Verb: NoticeNote, Note: NoteNoticesOn, Channel: notice.Mail, Name: strings.Repeat("a", notice.MaxTitle+1)},
		"off by no channel":      {Verb: NoticeNote, Note: NoteNoticesOff},
		"off, from somewhere":    {Verb: NoticeNote, Note: NoteNoticesOff, Channel: notice.Mail, Name: "IT on call"},
		"off, with a why":        {Verb: NoticeNote, Note: NoteNoticesOff, Channel: notice.Mail, Why: "no"},
		"not made, no why":       {Verb: BackupNote, Note: NoteFailed},
		"not made, two lines":    {Verb: BackupNote, Note: NoteFailed, Why: "the disk\nis full"},
		"not made, a long why":   {Verb: BackupNote, Note: NoteFailed, Why: strings.Repeat("a", MaxNoteWhy+1)},
		"no verb":                {Name: "Leyla"},
		"an unknown verb":        {Verb: "admin-promote", Name: "Leyla"},
		"list with a name":       {Verb: AdminList, Name: "Leyla"},
		"list with revoke":       {Verb: AdminList, Revoke: true},
		"remove with a device":   {Verb: AdminRemove, Name: "Leyla", Device: dev},
		"remove with a key":      {Verb: AdminRemove, Name: "Leyla", Key: key},
		"remove with a code":     {Verb: AdminRemove, Name: "Leyla", Code: "123456"},
		"remove with no name":    {Verb: AdminRemove},
		"codes with no name":     {Verb: AdminCodes},
		"codes and revoke":       {Verb: AdminCodes, Name: "Leyla", Revoke: true},
		"codes on two lines":     {Verb: AdminCodes, Name: "Leyla\nroot"},
		"list with terms":        {Verb: AdminList, Terms: terms},
		"remove with terms":      {Verb: AdminRemove, Name: "Leyla", Terms: terms},
		"terms with terms":       {Verb: CertTerms, Terms: terms},
		"terms with a name":      {Verb: CertTerms, Name: "Leyla"},
		"forget with terms":      {Verb: CertForget, Terms: terms},
		"forget with revoke":     {Verb: CertForget, Revoke: true},
		"terms by hand":          {Verb: CertTerms, Hand: true},
		"forget by hand":         {Verb: CertForget, Hand: true},
		"record said by hand":    {Verb: CertHand, Terms: terms, Directory: dir, Hand: true},
		"record with no terms":   {Verb: CertHand, Directory: dir},
		"record with no CA":      {Verb: CertHand, Terms: terms},
		"record, CA over HTTP":   {Verb: CertHand, Terms: terms, Directory: "http://acme-v02.api.letsencrypt.org/directory"},
		"record with a name":     {Verb: CertHand, Terms: terms, Directory: dir, Name: "Leyla"},
		"order with no terms":    {Verb: CertOrder, Directory: dir},
		"order with no CA":       {Verb: CertOrder, Terms: terms},
		"order with neither":     {Verb: CertOrder},
		"order with a name":      {Verb: CertOrder, Terms: terms, Directory: dir, Name: "Leyla"},
		"order with a key":       {Verb: CertOrder, Terms: terms, Directory: dir, Key: key},
		"order, terms no URL":    {Verb: CertOrder, Terms: "yes", Directory: dir},
		"order, terms two lines": {Verb: CertOrder, Terms: "https://x.test/a\nb", Directory: dir},
		"order, terms too long":  {Verb: CertOrder, Terms: "https://x.test/" + strings.Repeat("a", 1024), Directory: dir},
		"order, CA over HTTP":    {Verb: CertOrder, Terms: terms, Directory: "http://acme-v02.api.letsencrypt.org/directory"},
		"order, CA with a user":  {Verb: CertOrder, Terms: terms, Directory: "https://u@acme-v02.api.letsencrypt.org/directory"},
		"order, CA two lines":    {Verb: CertOrder, Terms: terms, Directory: "https://x.test/a\nb"},
		"order, CA too long":     {Verb: CertOrder, Terms: terms, Directory: "https://x.test/" + strings.Repeat("a", 512)},
		"terms with a CA":        {Verb: CertTerms, Directory: dir},
		"forget with a CA":       {Verb: CertForget, Directory: dir},
		"places own with a CA":   {Verb: CertPlacesOwn, Directory: dir},
		"places own with terms":  {Verb: CertPlacesOwn, Terms: terms},
		"places own with a name": {Verb: CertPlacesOwn, Name: "Leyla"},
		"list with a CA":         {Verb: AdminList, Directory: dir},
		"a copy to a name":       {Verb: AuditCopy, Note: NoteCopyTo, Name: "logs.example.org"},
		"a copy, of a backup":    {Verb: AuditCopy, Note: NoteMade},
		"a copy and why":         {Verb: AuditCopy, Why: "no"},
		"check with a name":      {Verb: DeviceCheck, Name: "Leyla"},
		"check with a key":       {Verb: DeviceCheck, Device: dev, Key: key},
		"check with a zone":      {Verb: DeviceCheck, Device: netip.MustParseAddr("fe80::1%wg0")},
	}
	for name, change := range map[string]func(*Request){
		"add with revoke":       func(r *Request) { r.Revoke = true },
		"add with no name":      func(r *Request) { r.Name = "" },
		"add with a long name":  func(r *Request) { r.Name = strings.Repeat("a", MaxName+1) },
		"add with two lines":    func(r *Request) { r.Name = "Le\nyla" },
		"add with no device":    func(r *Request) { r.Device = netip.Addr{} },
		"add with a 4-in-6":     func(r *Request) { r.Device = netip.MustParseAddr("::ffff:10.77.0.10") },
		"add with a zone":       func(r *Request) { r.Device = netip.MustParseAddr("fe80::1%wg0") },
		"add with a short key":  func(r *Request) { r.Key = key[:31] },
		"add with no key":       func(r *Request) { r.Key = nil },
		"add with a short seed": func(r *Request) { r.Seed = seed[:31] },
		"add with no code":      func(r *Request) { r.Code = "" },
		"add with a long code":  func(r *Request) { r.Code = "1234567" },
		"add with terms":        func(r *Request) { r.Terms = terms },
		"add with a CA":         func(r *Request) { r.Directory = dir },
	} {
		r := add
		r.Key = bytes.Clone(add.Key)
		change(&r)
		bad[name] = r
	}
	for name, r := range bad {
		if _, err := EncodeRequest(r); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: written", name)
		}
	}
	// Read as sent by something other than this package.
	for name, text := range map[string]string{
		"an unknown field":    `{"verb":"admin-list","admin":true}`,
		"two messages":        `{"verb":"admin-list"}{"verb":"admin-list"}`,
		"something after":     `{"verb":"admin-list"} x`,
		"an array":            `[{"verb":"admin-list"}]`,
		"null":                `null`,
		"nothing":             ``,
		"a name for list":     `{"verb":"admin-list","name":"Leyla"}`,
		"a device not parsed": `{"verb":"admin-add","name":"L","device":"10.77.0","key":"` + strings.Repeat("A", 43) + `=","seed":"` + seed + `","code":"123456"}`,
		"a key not base64":    `{"verb":"admin-add","name":"L","device":"10.77.0.10","key":"!","seed":"` + seed + `","code":"123456"}`,
		"too large":           `{"verb":"admin-list"}` + strings.Repeat(" ", MaxMessage),
		"a field twice cased": `{"verb":"admin-list","Verb":"admin-add"}`,
	} {
		if _, err := DecodeRequest([]byte(text)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: read", name)
		}
	}
}

func TestRepliesTravelInTheirVerbsOneForm(t *testing.T) {
	reqs := requests()
	good := map[string][2]any{
		"added here":      {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}},
		"added remote":    {reqs["add remote"], Reply{OK: true, ServerKey: key, Recovery: codes(10)}},
		"listed none":     {reqs["list"], Reply{OK: true}},
		"listed":          {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Device: dev, Added: 1, RecoveryLeft: 10, InSet: true}}}},
		"removed":         {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet}},
		"removed, out":    {reqs["remove"], Reply{OK: true, Device: dev, Fate: WasOut}},
		"removed, gone":   {reqs["remove"], Reply{OK: true, Device: dev, Fate: WasGone}},
		"revoked":         {reqs["undo"], Reply{OK: true, Device: dev, Fate: Revoked}},
		"revoked, gone":   {reqs["undo"], Reply{OK: true, Device: dev, Fate: WasGone}},
		"refused":         {reqs["add here"], Reply{Why: "an admin has that name already"}},
		"the terms":       {reqs["terms"], Reply{OK: true, Terms: terms, Directory: dir}},
		"with an account": {reqs["terms"], Reply{OK: true, Terms: terms, Directory: dir, Account: "https://acme-v02.api.letsencrypt.org/acme/acct/7"}},
		"by hand before":  {reqs["terms"], Reply{OK: true, Terms: terms, Directory: dir, ByHand: true}},
		"one record":      {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, issuer.SeenNone)}}},
		"two records":     {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, issuer.SeenAll), record(2, issuer.SeenOther)}}},
		"none to write":   {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{{At: record(1, 1).At, Until: record(1, 1).Until, Seen: issuer.SeenNeedless}}}},
		"no record":       {reqs["the record"], Reply{Why: "Let's Encrypt could not be reached, or failed"}},
		"hand's stage":    {reqs["by hand"], Reply{Stage: issuer.StageVisible}},
		"a stage":         {reqs["order"], Reply{Stage: issuer.StageRequest}},
		"the last one":    {reqs["order"], Reply{Stage: issuer.StageFinish}},
		"ordered":         {reqs["order"], Reply{OK: true, Until: 1_800_000_000, SHA256: sum}},
		"not ordered":     {reqs["order"], Reply{Why: "at the step \"Checking the DNS token\": no deSEC token was given yet"}},
		"forgotten":       {reqs["forget"], Reply{OK: true}},
		"own noted":       {reqs["places own"], Reply{OK: true}},
		"a copy comes":    {reqs["store copy"], Reply{OK: true, Size: 1 << 40}},
		"no copy":         {reqs["store copy"], Reply{Why: "too little room on the gate's disk"}},
		"noted":           {reqs["not made"], Reply{OK: true}},
		"new codes":       {reqs["codes"], Reply{OK: true, Recovery: codes(10)}},
		"no device":       {reqs["check"], Reply{OK: true, Check: &Check{}}},
		"checked": {reqs["check"], Reply{OK: true, Check: &Check{More: 2, Reached: true, Last: 5, CertEnds: 9, Devices: []Checked{
			{Called: "Leyla's admin device", Addr: dev, Say: "its tunnel is on", Calls: true, On: true},
			{Called: "a device", Addr: netip.MustParseAddr("fd00::5"), Say: "last heard", At: 5, More: "it has no person yet"}}}}},
		"reached, no time": {reqs["check"], Reply{OK: true, Check: &Check{Reached: true}}},
		"checked one":      {reqs["check one"], Reply{OK: true, Check: &Check{Devices: []Checked{{Called: "a device", Addr: dev, Say: "nothing heard, ever"}}}}},
		"not known yet":    {reqs["check one"], Reply{OK: true, Check: &Check{}}},
		"no copy is on":    {reqs["the copy"], Reply{OK: true}},
		"a copy is on":     {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Sent: 7, Last: 8, Arrived: 9, Unsure: true}}},
		"a copy fails": {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Trial: true, Since: 5, Last: 8, Tries: 2, Failing: 6,
			Wrong: "logs.example.org does not answer.", Waiting: "Borte tries again."}}},
		"the copy goes there": {reqs["copy to"], Reply{OK: true}},
		"none is outside":     {reqs["ceiling"], Reply{OK: true, Outside: &Outside{}}},
		"some are outside": {reqs["ceiling"], Reply{OK: true, Outside: &Outside{More: 2, Places: []Left{
			{Name: "Wiki", Where: "https://10.30.0.8", People: 14}, {Name: "Customer database", Where: "10.30.0.5, TCP 5432"}}}}},
		"no such ceiling": {reqs["ceiling"], Reply{Why: "borted could not read its places"}},
	}
	for name, pair := range good {
		req, r := pair[0].(Request), pair[1].(Reply)
		b, err := EncodeReply(req, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := DecodeReply(req, b)
		if err != nil || !reflect.DeepEqual(back, r) {
			t.Fatalf("%s: read back %+v, %v", name, back, err)
		}
	}
	bad := map[string][2]any{
		"no records":                     {reqs["the record"], Reply{OK: true}},
		"records of nothing":             {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{}}},
		"three records":                  {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, 1), record(2, 1), record(3, 1)}}},
		"records in two places":          {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, 1), elsewhere}}},
		"a record of no value":           {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{{At: record(1, 1).At, Until: record(1, 1).Until, Seen: issuer.SeenNone}}}},
		"a record on two lines":          {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{twoLines}}},
		"a record and a certificate":     {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, 1)}, Until: 1_800_000_000, SHA256: sum}},
		"a record and no answer":         {reqs["the record"], Reply{Why: "no", Records: []issuer.Hand{record(1, 1)}}},
		"a record for an order":          {reqs["by hand"], Reply{OK: true, Records: []issuer.Hand{record(1, 1)}}},
		"a stage of a record":            {reqs["the record"], Reply{Stage: issuer.StageRequest}},
		"by hand, for a record":          {reqs["the record"], Reply{OK: true, Records: []issuer.Hand{record(1, 1)}, ByHand: true}},
		"by hand, for a list":            {reqs["list"], Reply{OK: true, ByHand: true}},
		"a copy of no size":              {reqs["store copy"], Reply{OK: true}},
		"a copy of a size below zero":    {reqs["store copy"], Reply{OK: true, Size: -1}},
		"a size in a list":               {reqs["list"], Reply{OK: true, Size: 1}},
		"a size in a note":               {reqs["made"], Reply{OK: true, Size: 1}},
		"a refused copy with a size":     {reqs["store copy"], Reply{Why: "no", Size: 1}},
		"a preshared key not asked for":  {reqs["add remote"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}},
		"no preshared key when asked":    {reqs["add here"], Reply{OK: true, ServerKey: key, Recovery: codes(10)}},
		"no server key":                  {reqs["add here"], Reply{OK: true, PSK: key, Recovery: codes(10)}},
		"nine recovery codes":            {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(9)}},
		"a recovery code on two lines":   {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: append(codes(9), "a\nb")}},
		"nine new codes":                 {reqs["codes"], Reply{OK: true, Recovery: codes(9)}},
		"new codes, one on two lines":    {reqs["codes"], Reply{OK: true, Recovery: append(codes(9), "a\nb")}},
		"new codes, one too long":        {reqs["codes"], Reply{OK: true, Recovery: append(codes(9), strings.Repeat("a", 33))}},
		"new codes and a key":            {reqs["codes"], Reply{OK: true, Recovery: codes(10), ServerKey: key}},
		"no new codes":                   {reqs["codes"], Reply{OK: true}},
		"codes in a removal":             {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet, Recovery: codes(10)}},
		"admins in an add":               {reqs["add here"], Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10), Admins: []Admin{}}},
		"keys in a list":                 {reqs["list"], Reply{OK: true, ServerKey: key}},
		"an admin with no device":        {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Added: 1}}}},
		"an admin with eleven codes":     {reqs["list"], Reply{OK: true, Admins: []Admin{{Name: "Leyla", Device: dev, Added: 1, RecoveryLeft: 11}}}},
		"too many admins":                {reqs["list"], Reply{OK: true, Admins: make([]Admin, MaxAdmins+1)}},
		"removed with no device":         {reqs["remove"], Reply{OK: true, Fate: LeftSet}},
		"removed with no fate":           {reqs["remove"], Reply{OK: true, Device: dev}},
		"a fate no one knows":            {reqs["remove"], Reply{OK: true, Device: dev, Fate: "lost"}},
		"revoked when not asked":         {reqs["remove"], Reply{OK: true, Device: dev, Fate: Revoked}},
		"set left, asked to revoke":      {reqs["undo"], Reply{OK: true, Device: dev, Fate: LeftSet}},
		"kept when asked to revoke":      {reqs["undo"], Reply{OK: true, Device: dev, Fate: WasOut}},
		"a fate in a list":               {reqs["list"], Reply{OK: true, Fate: WasGone}},
		"a fate in an add":               {reqs["add remote"], Reply{OK: true, ServerKey: key, Recovery: codes(10), Fate: LeftSet}},
		"a refusal with a fate":          {reqs["remove"], Reply{Why: "no", Fate: WasGone}},
		"a refusal with no reason":       {reqs["remove"], Reply{}},
		"a refusal with two lines":       {reqs["remove"], Reply{Why: "no\nreason"}},
		"a refusal that carries a key":   {reqs["add here"], Reply{Why: "no", ServerKey: key}},
		"a refusal that carries codes":   {reqs["add here"], Reply{Why: "no", Recovery: codes(10)}},
		"a refusal with a long reason":   {reqs["remove"], Reply{Why: strings.Repeat("a", MaxWhy+1)}},
		"done with a reason":             {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet, Why: "and why"}},
		"a reply to a request not valid": {Request{Verb: "admin-promote"}, Reply{OK: true}},
		"terms with no directory":        {reqs["terms"], Reply{OK: true, Terms: terms}},
		"a directory with no terms":      {reqs["terms"], Reply{OK: true, Directory: dir}},
		"a directory over HTTP":          {reqs["terms"], Reply{OK: true, Terms: terms, Directory: "http://acme-v02.api.letsencrypt.org/directory"}},
		"terms that are no address":      {reqs["terms"], Reply{OK: true, Terms: "yes", Directory: dir}},
		"terms with an end date":         {reqs["terms"], Reply{OK: true, Terms: terms, Directory: dir, Until: 1}},
		"an account over HTTP":           {reqs["terms"], Reply{OK: true, Terms: terms, Directory: dir, Account: "http://acme-v02.api.letsencrypt.org/acme/acct/7"}},
		"an account and no terms":        {reqs["terms"], Reply{OK: true, Directory: dir, Account: "https://acme-v02.api.letsencrypt.org/acme/acct/7"}},
		"terms in a list":                {reqs["list"], Reply{OK: true, Terms: terms}},
		"a directory in a removal":       {reqs["remove"], Reply{OK: true, Device: dev, Fate: LeftSet, Directory: dir}},
		"a stage of a list":              {reqs["list"], Reply{Stage: issuer.StageRequest}},
		"a stage of the terms":           {reqs["terms"], Reply{Stage: issuer.StageAccount}},
		"a stage no one knows":           {reqs["order"], Reply{Stage: issuer.StageFinish + 1}},
		"a stage that is done":           {reqs["order"], Reply{OK: true, Stage: issuer.StageRequest}},
		"a stage with a reason":          {reqs["order"], Reply{Stage: issuer.StageRequest, Why: "no"}},
		"a stage with an end date":       {reqs["order"], Reply{Stage: issuer.StageFinish, Until: 1}},
		"ordered with no fingerprint":    {reqs["order"], Reply{OK: true, Until: 1_800_000_000}},
		"ordered with a short one":       {reqs["order"], Reply{OK: true, Until: 1_800_000_000, SHA256: sum[:31]}},
		"ordered with no end":            {reqs["order"], Reply{OK: true, SHA256: sum}},
		"ordered, ending before 1970":    {reqs["order"], Reply{OK: true, Until: -1, SHA256: sum}},
		"ordered with the terms":         {reqs["order"], Reply{OK: true, Until: 1_800_000_000, SHA256: sum, Terms: terms}},
		"an order refused with its end":  {reqs["order"], Reply{Why: "no", Until: 1_800_000_000}},
		"forgotten with the terms":       {reqs["forget"], Reply{OK: true, Terms: terms}},
		"forgotten with a fingerprint":   {reqs["forget"], Reply{OK: true, SHA256: sum}},
		"own noted with the terms":       {reqs["places own"], Reply{OK: true, Terms: terms}},
		"a check that says nothing":      {reqs["check"], Reply{OK: true}},
		"a copy told of":                 {reqs["copy off"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5}}},
		"a copy in a list":               {reqs["list"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5}}},
		"a copy to nowhere":              {reqs["the copy"], Reply{OK: true, Copy: &Copy{Since: 5}}},
		"a copy since never":             {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs}}},
		"a copy that arrived in 1969":    {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Arrived: -1}}},
		"a copy that fails, not why":     {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Tries: 1, Failing: 6, Waiting: "W."}}},
		"a copy that fails since never":  {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Tries: 1, Wrong: "No.", Waiting: "W."}}},
		"a copy with less than no tries": {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Tries: -1, Failing: 6, Wrong: "No.", Waiting: "W."}}},
		"a copy that waits in two lines": {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Tries: 1, Failing: 6, Wrong: "No.", Waiting: "a\nb"}}},
		"a copy that arrives and is bad": {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Wrong: "No."}}},
		"a copy that arrives and waits":  {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Waiting: "No."}}},
		"a copy that fails, and did not": {reqs["the copy"], Reply{OK: true, Copy: &Copy{Server: logs, Since: 5, Failing: 6}}},
		"a check with admins":            {reqs["check"], Reply{OK: true, Check: &Check{}, Admins: []Admin{}}},
		"a check in a list":              {reqs["list"], Reply{OK: true, Check: &Check{}}},
		"a check of less than none":      {reqs["check"], Reply{OK: true, Check: &Check{More: -1}}},
		"a time and nothing came":        {reqs["check"], Reply{OK: true, Check: &Check{Last: 5}}},
		"a time before 1970":             {reqs["check"], Reply{OK: true, Check: &Check{Reached: true, Last: -5}}},
		"a certificate ended in 1969":    {reqs["check"], Reply{OK: true, Check: &Check{CertEnds: -5}}},
		"two devices for one":            {reqs["check one"], Reply{OK: true, Check: &Check{Devices: []Checked{seen(), seen()}}}},
		"one device and more for one":    {reqs["check one"], Reply{OK: true, Check: &Check{Devices: []Checked{seen()}, More: 1}}},
	}
	for name, change := range map[string]func(*Checked){
		"a device with no name":          func(d *Checked) { d.Called = "" },
		"a device's name on two lines":   func(d *Checked) { d.Called = "a\nb" },
		"a device that clears a screen":  func(d *Checked) { d.Called = "a\x1b[2J" },
		"a device's name too long":       func(d *Checked) { d.Called = strings.Repeat("a", maxSaid+1) },
		"a device with no address":       func(d *Checked) { d.Addr = netip.Addr{} },
		"another device than the one":    func(d *Checked) { d.Addr = dev.Next() },
		"a device that is nowhere":       func(d *Checked) { d.Say = "" },
		"a device's line on two lines":   func(d *Checked) { d.Say = "a\nb" },
		"what else stops it, two lines":  func(d *Checked) { d.More = "a\nb" },
		"a device heard before 1970":     func(d *Checked) { d.At = -1 },
		"a tunnel on, and nothing calls": func(d *Checked) { d.On = true },
	} {
		d := seen()
		change(&d)
		bad[name] = [2]any{reqs["check one"], Reply{OK: true, Check: &Check{Devices: []Checked{d}}}}
	}
	for name, o := range map[string]*Outside{
		"nothing of what is outside": nil,
		"fewer than none outside":    {More: -1},
		"a place without a name":     {Places: []Left{{Where: "10.30.0.5, TCP 5432"}}},
		"a place's name, two lines":  {Places: []Left{{Name: "Wiki\nfine", Where: "10.30.0.5, TCP 5432"}}},
		"a place that is nowhere":    {Places: []Left{{Name: "Wiki"}}},
		"a place, two lines":         {Places: []Left{{Name: "Wiki", Where: "10.30.0.5\x1b[2J"}}},
		"fewer than no people":       {Places: []Left{{Name: "Wiki", Where: "10.30.0.5, TCP 5432", People: -1}}},
	} {
		bad[name] = [2]any{reqs["ceiling"], Reply{OK: true, Outside: o}}
	}
	bad["admins and what is outside"] = [2]any{reqs["list"], Reply{OK: true, Outside: &Outside{}}}
	for name, pair := range bad {
		req, r := pair[0].(Request), pair[1].(Reply)
		if _, err := EncodeReply(req, r); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: written", name)
		}
	}
	// A reply read against another verb is refused.
	b, _ := EncodeReply(reqs["add here"], good["added here"][1].(Reply))
	if _, err := DecodeReply(reqs["add remote"], b); !errors.Is(err, ErrMessage) {
		t.Error("a reply with a preshared key was read for a request without one")
	}
	if _, err := DecodeReply(reqs["list"], []byte(`{"ok":true,"extra":1}`)); !errors.Is(err, ErrMessage) {
		t.Error("a reply with an unknown field was read")
	}
	// A stage is read only for an order, and only as a stage there is.
	for _, text := range []string{`{"ok":false,"stage":300}`, `{"ok":false,"stage":-1}`, `{"ok":false,"stage":"1"}`, `{"ok":false,"stage":0}`} {
		if _, err := DecodeReply(reqs["order"], []byte(text)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s was read", text)
		}
	}
	b, _ = EncodeReply(reqs["order"], Reply{Stage: issuer.StageWrite})
	if r, err := DecodeReply(reqs["order"], b); err != nil || !r.Staged() || r.Stage != issuer.StageWrite {
		t.Fatalf("a stage read back as %+v, %v", r, err)
	}
	if _, err := DecodeReply(reqs["forget"], b); !errors.Is(err, ErrMessage) {
		t.Error("a stage was read for a request that orders nothing")
	}
	if r := (Reply{OK: true, Until: 1, SHA256: sum}); r.Staged() {
		t.Error("the final reply says more follow")
	}
}

// seen is a device as a check says it.
func seen() Checked { return Checked{Called: "a device", Addr: dev, Say: "nothing heard, ever"} }

// TestAReplyHoldsTheDevicesThereIsRoomFor: however long the names are, the
// reply can be written, and it counts what it leaves out.
func TestAReplyHoldsTheDevicesThereIsRoomFor(t *testing.T) {
	req := requests()["check"]
	for name, tc := range map[string]struct {
		called    string
		all, held int // held -1: some, not all
	}{
		"none":                     {"", 0, 0},
		"a few":                    {"Leyla's admin device", 40, 40},
		"many":                     {"Leyla's admin device", 5000, -1},
		"names JSON writes longer": {strings.Repeat("<", maxSaid), 40, -1},
	} {
		all := make([]Checked, tc.all)
		for i := range all {
			all[i] = Checked{Called: tc.called, Addr: dev, Say: "last heard", At: 1_800_000_000, More: "it has no person yet"}
		}
		c := &Check{More: 7, Reached: true, Last: 1 << 40, CertEnds: 1 << 40}
		c.Hold(all)
		if len(c.Devices)+c.More != tc.all+7 || tc.held >= 0 && len(c.Devices) != tc.held || tc.held < 0 && (len(c.Devices) < 5 || c.More == 7) {
			t.Errorf("%s: %d of %d are held, %d more", name, len(c.Devices), tc.all, c.More)
		}
		if _, err := EncodeReply(req, Reply{OK: true, Check: c}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAReplyHoldsThePlacesThereIsRoomFor is the same of what a ceiling leaves
// outside, up to as many places as Borte keeps.
func TestAReplyHoldsThePlacesThereIsRoomFor(t *testing.T) {
	for name, tc := range map[string]struct {
		called    string
		all, held int // held -1: some, not all
	}{
		"none":                     {"", 0, 0},
		"a few":                    {"Customer database", 40, 40},
		"many":                     {"Customer database", 256, -1},
		"names JSON writes longer": {strings.Repeat("<", MaxName), 256, -1},
	} {
		all := make([]Left, tc.all)
		for i := range all {
			all[i] = Left{Name: tc.called, Where: "[2001:db8:20:30:40:50:60:70], TCP 1, 3, 5, 7 and 60 more", People: 256}
		}
		var o Outside
		o.Hold(all)
		if len(o.Places)+o.More != tc.all || tc.held >= 0 && len(o.Places) != tc.held || tc.held < 0 && (len(o.Places) < 5 || o.More == 0) {
			t.Errorf("%s: %d of %d are held, %d more", name, len(o.Places), tc.all, o.More)
		}
		if _, err := EncodeReply(requests()["ceiling"], Reply{OK: true, Outside: &o}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMessagesNeverPrint(t *testing.T) {
	req := requests()["add here"]
	reply := Reply{OK: true, ServerKey: key, PSK: key, Recovery: codes(10)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		for _, v := range []any{req, &req, reply, &reply} {
			out := fmt.Sprintf(verb, v)
			if !strings.Contains(out, "redacted") || strings.Contains(out, seed) || strings.Contains(out, "7KQ4") {
				t.Errorf("%s printed %s", verb, out)
			}
		}
	}
}

func FuzzDecodeRootRequest(f *testing.F) {
	for _, r := range requests() {
		b, _ := EncodeRequest(r)
		f.Add(b)
	}
	f.Add([]byte(`{"verb":"admin-list","x":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeRequest(data)
		if err != nil {
			return
		}
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatalf("a request read could not be written: %v", err)
		}
		again, err := DecodeRequest(b)
		if err != nil || !reflect.DeepEqual(again, r) {
			t.Fatalf("a request does not read back the same: %v", err)
		}
	})
}
