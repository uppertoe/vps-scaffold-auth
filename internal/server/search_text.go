package server

// The strings of the admin search (admin_search.go and static/search.js),
// put to the owner for approval in the stage 4 pull request. Change them
// only with the owner's agreement.

// The search boxes.
const (
	// msgSearchLabel labels every search box for a screen reader, and is
	// the placeholder of the large boxes on Home and the search page.
	msgSearchLabel = "Search people, apps, groups and cards"
	// msgSearchSide is the placeholder of the sidebar's search box.
	msgSearchSide   = "Search"
	msgSearchButton = "Search"
	// msgSearchPhone names the top bar's search button on a phone.
	msgSearchPhone = "Search"
)

// The results page.
const (
	msgSearchTitle    = "Search"
	msgSearchStart    = "Enter part of an email address, or part of the name of an app, group or card."
	msgSearchNone     = "No person, app, group or card matches “%s”."
	msgSearchOpen     = "Open %s"
	msgSearchShowAll  = "Show all %d"
	msgSearchAllKinds = "All results"
	msgSearchAllFor   = "Show all results for “%s”"

	msgSearchHeadPeople = "People"
	msgSearchHeadApps   = "Apps"
	msgSearchHeadGroups = "Groups and lists"
	msgSearchHeadCards  = "Break-glass cards"
)

// The line under each result.
const (
	// A person, by the first that applies.
	msgSearchSignedIn = "Signed in now"
	msgSearchLastUsed = "Last used an app on %s"
	msgSearchOnList   = "On the list %s"
	msgSearchOnLists  = "On %d lists"
	msgSearchDirect   = "Given a role in %s directly"
	msgSearchInvited  = "Invited to %s"
	// The address typed in full, when the gateway has no record of it.
	msgSearchUnseen = "The gateway has no record of this address."
	// A group or list.
	msgSearchDomain    = "Everyone at %s"
	msgSearchListN     = "A list of %d people"
	msgSearchListOne   = "A list of one person"
	msgSearchListEmpty = "An empty list"
	msgSearchListFeed  = "A list filled from a feed"
	// A card.
	msgSearchCardOpens = "Opens %s"
	msgSearchCardNone  = "Opens nothing"
	msgSearchCardGone  = "Withdrawn"
)

// What a screen reader hears from the live results (search.js reads them
// from the search box's data attributes).
const (
	msgSearchListbox = "Search results"
	msgSearchCountN  = "%d results"
	msgSearchCount1  = "1 result"
	msgSearchCount0  = "No results"
)
