package server

// Wording for card roles: roles an app's snippet keeps for break-glass cards
// only (@card-role). DRAFTS awaiting the owner's approval, 1 December 2026.
// Each string is kept here, once.

// The new-card form: the role a card holds, and its refusals.
const (
	// msgCardRoleHeading heads the form's role section.
	msgCardRoleHeading = "Role the card holds"
	// msgCardRoleHint introduces the role choice of an app that declares
	// card roles.
	msgCardRoleHint = "A card holds the User role or one of the roles that the app keeps for cards. A card with a role kept for cards reaches only the pages that the role guards."
	// msgCardRoleUserSays describes the User choice.
	msgCardRoleUserSays = "The card reaches every page the User role reaches."
	// msgCardRoleCardSays describes a card role's choice; %s is its label.
	msgCardRoleCardSays = "The card reaches only the pages that the %s role guards."
	// msgCardPagesHintRoles replaces msgCardPagesHint for an app that
	// declares card roles; %s is the app's label.
	msgCardPagesHintRoles = "The app's snippet names the pages that a scan can open. A card opens only a page that its role reaches in %s, and never an administrator's page or another app."
	// msgCardNoRole refuses a role that is neither User nor one of the
	// app's card roles.
	msgCardNoRole = "Choose the User role or one of the app's roles for cards."
	// msgCardPageNeedsRole refuses a page the chosen role cannot reach; %s
	// is the role's label.
	msgCardPageNeedsRole = "A card with the %s role cannot open the page that you chose. Choose another page, or choose another role."
	// msgCardLocationTooLong refuses a location over maxCardLabel
	// characters.
	msgCardLocationTooLong = "A location can have no more than 100 characters."
)

// A card's page and the cards list.
const (
	// msgCardRoleFact is the label of the role on a card's page, and the
	// cards list's column.
	msgCardRoleFact = "Role"
	// msgCardRoleForCards follows a card role's label on a card's page.
	msgCardRoleForCards = "Kept for cards only"
	// msgCardRoleGoneNote is the cards list's note when a card holds a role
	// its app no longer keeps for cards, so that the card opens nothing.
	msgCardRoleGoneNote = "Each card in this section holds a role that its app no longer keeps for cards. The gateway refuses every scan of such a card. You can withdraw each card from its page."
)

// The app page.
const (
	// msgCardRoleRow marks a card role's row on the app page and the Apps
	// overview.
	msgCardRoleRow = "For cards only"
	// msgCardRoleNoCards is a card role's row when no card holds it.
	msgCardRoleNoCards = "No card has this role."
	// msgCardRoleNewCard links a card role's row to the new-card form.
	msgCardRoleNewCard = "Create a card with this role"
	// msgNeedsWithCardRoles is the Paths table's Needs cell for the User
	// role or a card role, in an app that declares card roles; %s is the
	// role's label.
	msgNeedsWithCardRoles = "The %s role, or any role that is not kept for cards"
	// msgCardRoleNotGiven refuses giving a card role to anyone but a card;
	// %s is the role's label.
	msgCardRoleNotGiven = "Only a break-glass card can have the %s role. Create a card with that role instead."
	// msgCardRoleLeftHeading and msgCardRoleLeftNote head the assignments
	// of a role that has since become a card role.
	msgCardRoleLeftHeading = "Roles now kept for cards"
	msgCardRoleLeftNote    = "The app's Caddy snippet now keeps the roles listed here for break-glass cards. The gateway admits nobody by these assignments and sends none of these roles to the app. Remove each assignment that is listed here."
	// msgCardRoleLeftLine is the attention line for an app with such
	// assignments, after a link to the app's page (its label).
	msgCardRoleLeftLine = " has role assignments for roles that its Caddy snippet now keeps for cards."
)

// msgInviteCardRole refuses resending an invitation to a role that the app
// has since kept for cards.
const msgInviteCardRole = "Nothing has been sent, because only a break-glass card can have the role that the invitation names."

// maxCardLabel caps a new card's location, in characters. The app kit
// accepts up to 200, so a longer location made before the cap still works.
const maxCardLabel = 100
