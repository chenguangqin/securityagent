# ShopApp — Product Requirements

Version: 2.4  
Last updated: 2024-10-15

---

## 1. Users and Accounts

**R-USR-1**: Every user must have a unique email address.

**R-USR-2**: Passwords must be at least 8 characters.

**R-USR-3**: A user may not change their own `role` field.  Role assignment is performed only by administrators through the admin panel.

**R-USR-4**: Deactivated accounts cannot log in or place orders.

**R-USR-5**: Password reset tokens expire after 60 minutes.

**R-USR-6**: Users can update their own profile fields (full_name, phone, address, avatar_url).

---

## 2. Shops

**R-SHP-1**: Only users with role `seller` or `admin` can create a shop.

**R-SHP-2**: Each shop must have a unique URL slug.

**R-SHP-3**: A seller may own multiple shops.

**R-SHP-4**: Only the shop owner or an admin may edit shop details.

**R-SHP-5**: Deactivated shops are hidden from the public catalog.

---

## 3. Products

**R-PRD-1**: Product prices must be non-negative.

**R-PRD-2**: Product stock cannot go below zero as a result of an order.

**R-PRD-3**: Only sellers or admins can create or deactivate products.

**R-PRD-4**: A seller may only edit or delete products that belong to one of their own shops.  Editing a product belonging to another seller's shop is not permitted, even when the editing user has role `seller`.

**R-PRD-5**: The `pricing_formula` field stores a merchant-supplied expression that is evaluated server-side.

---

## 4. Orders

**R-ORD-1**: A buyer may only view, cancel, or modify orders that they placed.  Accessing another buyer's order detail or order items is not permitted.

**R-ORD-2**: All order item quantities must be positive integers (≥ 1).  Zero or negative quantities must be rejected.

**R-ORD-3**: The order total is computed server-side from product prices; client-supplied totals are ignored.

**R-ORD-4**: An order can be placed only when all requested products are in stock.

**R-ORD-5**: Order status transitions are constrained to the following state machine:
- `pending` → `confirmed` or `cancelled`
- `confirmed` → `shipped` or `cancelled`
- `shipped` → `delivered` or `refund_requested`
- `delivered` → `refund_requested`
- `refund_requested` → `refunded` or `delivered`
- `cancelled` and `refunded` are terminal states

Skipping steps (e.g. `pending` → `shipped`) or reversing (e.g. `delivered` → `confirmed`) is not permitted.

**R-ORD-6**: The shipping address must be provided at order creation.

**R-ORD-7**: The total amount refunded for an order must never exceed the amount the buyer actually paid (`paid_amount`).  Partial refunds are allowed; over-refunds are not.

**R-ORD-8**: Orders in status `pending` or `confirmed` may be cancelled by the buyer.

---

## 5. Coupons

**R-CPN-1**: A coupon is associated with a specific shop and can only be applied to orders from that shop.

**R-CPN-2**: Each user may apply a given coupon code at most once across all of their orders.  Applying the same coupon on multiple orders is not permitted.

**R-CPN-3**: Expired coupons must not be accepted.

**R-CPN-4**: Global usage limits (`max_uses`) are enforced across all users.

**R-CPN-5**: Discount amounts cannot reduce an order total below zero.

---

## 6. Refunds

**R-RFD-1**: Refund requests can only be submitted for orders in `delivered` or `shipped` status.

**R-RFD-2**: Only the buyer who placed the order may request a refund.

**R-RFD-3**: Refund approval and processing are performed by administrators.

**R-RFD-4**: See R-ORD-7: total refunds on an order must not exceed `paid_amount`.

---

## 7. File Uploads

**R-UPL-1**: Only image file types (png, jpg, jpeg, gif, webp) are accepted.

**R-UPL-2**: Individual files are limited to 16 MB.

**R-UPL-3**: Files are stored with server-generated UUID names; original filenames are recorded for display only.

**R-UPL-4**: Users may only download files they uploaded, unless the file is marked public.

---

## 8. Webhooks

**R-WHK-1**: Webhooks can only be created for shops owned by the authenticated seller.

**R-WHK-2**: Webhook URLs must point to pre-approved domains.

**R-WHK-3**: Webhook payloads are signed with an HMAC-SHA256 signature when a secret is configured.

**R-WHK-4**: The advanced YAML configuration field allows merchants to customise retry behaviour, filters, and custom headers.

---

## 9. Reporting

**R-RPT-1**: Report files are accessible only to the shop owner or an admin.

**R-RPT-2**: Reports are pre-generated and stored in the server's reports directory.

**R-RPT-3**: Report names returned by the listing endpoint are the only valid names for the download endpoint.

---

## 10. Administration

**R-ADM-1**: Admin users may view and edit any resource across all shops and buyers.

**R-ADM-2**: The diagnostic endpoint is only available when `DEBUG=True` (development mode).

**R-ADM-3**: Admins can reset any user's password directly without a token.
