#+vet explicit-allocators
package EzPassMan

import "base:intrinsics"

import "core:c"
import "core:crypto"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time"
import "core:thread"
import "core:encoding/endian"
import "core:mem"

import mu "../common/microui_modified"
import ss "../common/smallstrings"
import crypto_core "../common/ezpassman_crypto_core"
import noise_net "../common/noise_networking"


// -------------------Networking code ----------------------------------------------------

RequestType :: enum u8 {
    NewUser = 1,
    FetchVault = 2,
    DeleteVault = 3,
    UpdateVault = 4,
    Error = 255,
}

Request :: struct {
    kind: RequestType,
    user_id: EzString,
    auth_token: u64,
}

request_to_bytes :: proc(dst: []u8, request: Request) {
	request := request
	assert(len(dst) == size_of(Request))
	dst[0] = cast(u8)request.kind
	endian.put_u64(dst[1:9], .Little, request.auth_token)
	ss.write_to_slice(dst[9:], request.user_id)

}

get_latest_vault :: proc(current_vault: ^crypto_core.Vault, user_id: ss.SmallString(255)) -> bool {
	// make connection to server and fetch vault
	server_endpoint, parsed_correctly := net.parse_endpoint("127.0.0.1:5000")
	if !parsed_correctly {
		panic("Failed to parse endpoint correctly")
	}
	connection, connection_error := noise_net.initiate_connection(server_endpoint)
	if connection_error != .none {
		return false
	} else {
		fmt.println("Connected to server")
		fmt.println("cipherstate: ")
		fmt.println(connection.cipherstates.c1_i_to_r)
	}

	request := Request{kind = .FetchVault, user_id = ss.from_string("test", 255), auth_token = 5}

	request_bytes : [size_of(Request)]u8
	request_to_bytes(request_bytes[:], request)

	status := noise_net.encrypt_and_send(&connection, request_bytes[:])
	if status != .none {
		fmt.println("Request sending status: ", status)
		return false
	} else {
		fmt.println("request sent successfully")
	}

	unverified_vault, recv_status := noise_net.receive_and_decrypt(&connection, context.allocator)

	if crypto_core.blob_is_valid(unverified_vault) {
		current_vault_pointer := rawptr((current_vault))
		mem.copy(current_vault_pointer, rawptr(raw_data(unverified_vault)), size_of(crypto_core.Vault))
		slice.zero(unverified_vault)
		delete(unverified_vault, context.allocator)
	}

	if recv_status != .none {
		fmt.println("vault_reception status: ", recv_status)
		return false
	} else {
		fmt.println("vault blob received")
	}

	if crypto_core.blob_is_valid(unverified_vault) {
		fmt.println("vault_verified")
		return true
	} else {
		fmt.println("Vault could not be verified")
		fmt.println(unverified_vault)
		return false
	}

	return true
   
}

upload_vault :: proc(current_vault: ^crypto_core.Vault, user_id: ss.SmallString(255)) {

}
 // ----------------------------------------------------------------------------------------


RowTable :: struct($N: int, $K: typeid, $V: typeid) where intrinsics.type_is_comparable(K) {
	[N]Row(K, V)
}

Row :: struct($K: typeid, $V: typeid) where intrinsics.type_is_comparable(K) {
	key: K,
	value: V,
}

ColumnTable :: struct($N: int, $K: typeid, $V: typeid) where intrinsics.type_is_comparable(K) {
	[N]K,
	[N]V,
}

SubCommand :: enum {
    id,
    username,
    password,
    note,
    generate,
}

Command :: enum {
    start,
    main_menu,
    view_vault,
    add_entry,
    delete_entry,
    edit_entry,
    entering_password,
}

EzString :: ss.SmallString(255)

AppState :: struct {
    user_id: ss.SmallString(255),
    verbose_vault: bool,
    command : Command,
    subcommand: SubCommand,
    help: bool,
    vault_fetched: time.Time,
    vault_synced: bool,
    password: EzString,
    ui_state: UiState,
}

MAX_WIDGETS :: 128

UiState :: struct {
	mu_ctx: mu.Context,
    bg: mu.Color,
    atlas_texture: RenderTexture2D,
    image: Image,
    screen_width: c.int,
    screen_height: c.int,
    key_map: [mu.Key][2]KeyboardKey,
    mouse_buttons_map : [mu.Mouse]MouseButton,
    screen_texture: RenderTexture2D,
	font: Font,
	scroll_state: f32,
	tab_ids: [dynamic; MAX_WIDGETS]mu.Id,
	current_tab_focus: int,
	text_bufs: [BufId]TextBuffer,
	filter_checkbox: FilterState,
	case_sensitive_search: bool,
	password_gen_boxes: PassGenState,
	selected_entry: int,
	starting_edit: bool,
	confirming_edit: bool,
	confirming_delete: bool,
}

BufId :: enum {
	scale,
	password,
	entry_id,
	username,
	note,
	filter,
}

clear_text_buffers :: proc(ui: ^UiState) {
	for &buffer in ui.text_bufs {
		zero_text_buffer(&buffer)
	}
}

TextBuffer :: struct {
	buf: [255]u8,
	len: int,
}

FilterState :: enum {
	contains,
	starts_with,
	ends_with,
}

PassGenState :: struct {
	numbers: bool,
	special: bool,
	uppers: bool,
	len: f32
}

zero_text_buffer :: proc(text_buffer: ^TextBuffer) {
	slice.zero(text_buffer.buf[:])
	text_buffer.len = 0
}

initialize_ui :: proc(state: ^UiState) {
	state.key_map = [mu.Key][2]KeyboardKey{
		.SHIFT     = {.LEFT_SHIFT,   .RIGHT_SHIFT},
		.CTRL      = {.LEFT_CONTROL, .RIGHT_CONTROL},
		.ALT       = {.LEFT_ALT,     .RIGHT_ALT},
		.BACKSPACE = {.BACKSPACE,    .KEY_NULL},
		.DELETE    = {.DELETE,       .KEY_NULL},
		.RETURN    = {.ENTER,        .KP_ENTER},
		.LEFT      = {.LEFT,         .KEY_NULL},
		.RIGHT     = {.RIGHT,        .KEY_NULL},
		.HOME      = {.HOME,         .KEY_NULL},
		.END       = {.END,          .KEY_NULL},
		.A         = {.A,            .KEY_NULL},
		.X         = {.X,            .KEY_NULL},
		.C         = {.C,            .KEY_NULL},
		.V         = {.V,            .KEY_NULL},
	}

	state.mouse_buttons_map = [mu.Mouse]MouseButton{
		.LEFT    = .LEFT,
		.RIGHT   = .RIGHT,
		.MIDDLE  = .MIDDLE,
	}

	state.screen_height = 540
	state.screen_width = 1024

	state.password_gen_boxes.len = 20
	state.current_tab_focus = -1
	state.starting_edit = true
}

reset_state :: proc(app_state: ^AppState) {
	ui := &app_state.ui_state
	clear_text_buffers(ui)
	ui.confirming_edit = false
	ui.current_tab_focus = 0
	ui.scroll_state = 0
	ui.selected_entry = 0
	ui.starting_edit = false
	clear(&ui.tab_ids)
}

uiw :: proc(state: ^UiState, x: f32) -> i32 {
	return i32(x*f32(state.screen_width))
}

set_ui_scale :: proc(state: ^UiState) {
	ctx := &state.mu_ctx
	mu.layout_row(
		ctx,
		{uiw(state, 50), state.screen_width/8},
		measure_text_height(ctx.style.font),
	)
	mu.label(ctx, "Set ui scale")
	if .SUBMIT in mu.textbox(ctx, state.text_bufs[.scale].buf[:], &state.text_bufs[.scale].len, opt = {.NO_SCROLL}) {
		mu.set_focus(ctx, ctx.last_id)
		str := transmute(string)state.text_bufs[.scale].buf[:state.text_bufs[.scale].len]
		scale, ok := strconv.parse_int(str)
		if ok {
			state.font.font_scale = f32(scale)/10
		} else {
		}
		state.text_bufs[.scale].len = 0
	}
	mu.label(ctx, "")
}

load_latest_vault_task :: proc(task: thread.Task) {
	data := cast(^BackgroundData)task.data
	get_latest_vault(data.vault_ptr, data.user_id)
}

get_and_add_entry :: proc(app_state: ^AppState, vault: ^crypto_core.Vault) {
	ui := &app_state.ui_state
	new_entry := crypto_core.Entry {
		id = EzString{len = u8(ui.text_bufs[.entry_id].len), data = ui.text_bufs[.entry_id].buf},
		username = EzString{len = u8(ui.text_bufs[.username].len), data = ui.text_bufs[.username].buf},
		password = EzString{len = u8(ui.text_bufs[.password].len), data = ui.text_bufs[.password].buf},
		note = EzString{len = u8(ui.text_bufs[.note].len), data = ui.text_bufs[.note].buf},
	}
	reset_state(app_state)
	app_state.command = .view_vault
	crypto_core.add_entry(vault, new_entry)
}

confirm_edit :: proc(app_state: ^AppState, vault: ^crypto_core.Vault) {
	ui := &app_state.ui_state
	ctx := &ui.mu_ctx
	confirm := false
	{mu.window(ctx, "Confirm Edit", mu.Rect{ui.screen_width/2-150, ui.screen_height/2 - 150,300, 300})
		if .SUBMIT in mu.button(ctx, "YES") {
			confirm = true
		}
		if .SUBMIT in mu.button(ctx, "NO") {
			confirm = false
		}
	}
	new_entry := crypto_core.Entry {
		id = EzString{len = u8(ui.text_bufs[.entry_id].len), data = ui.text_bufs[.entry_id].buf},
		username = EzString{len = u8(ui.text_bufs[.username].len), data = ui.text_bufs[.username].buf},
		password = EzString{len = u8(ui.text_bufs[.password].len), data = ui.text_bufs[.password].buf},
		note = EzString{len = u8(ui.text_bufs[.note].len), data = ui.text_bufs[.note].buf},
	}
	crypto_core.set_entry(vault, ui.selected_entry, new_entry)
	reset_state(app_state)
	ui.starting_edit = true
	app_state.command = .view_vault
}

generate_password :: proc(ui: ^UiState) {
    base := "abcdefghijklmnopqrstuvwxyz" //26
    caps := "ABCDEFGHIJKLMNOPQRSTUVWXYZ" //26
    numbers := "0123456789"				 //10
    special :="!@#$%^&*()-_=+"			 //14

	temp_buf : [255]u8
	temp := temp_buf[:int(ui.password_gen_boxes.len)]
	
	defer slice.zero(temp)
	crypto.rand_bytes(temp)

	zero_text_buffer(&ui.text_bufs[.password])

	alphabet : EzString
	ss.extend_with_string(&alphabet, base)
	if ui.password_gen_boxes.uppers {
		ss.extend_with_string(&alphabet, caps)
	}
	if ui.password_gen_boxes.numbers {
		ss.extend_with_string(&alphabet, numbers)		
	}
	if ui.password_gen_boxes.special {
		ss.extend_with_string(&alphabet, special)
	}
	
	for i in 0..<len(temp) {
		infinity_guard := 0
		for temp[i] > 255 - (255 % alphabet.len) {
			assert(infinity_guard < 10_000, "infinity guard exceeded")
			crypto.rand_bytes(temp[i:i+1])
			infinity_guard += 1
		}
		ui.text_bufs[.password].buf[i] = alphabet.data[temp[i] % alphabet.len]
		ui.text_bufs[.password].len += 1
	}
}

BackgroundData :: struct {
	vault_ptr: ^crypto_core.Vault,
	user_id: EzString,
}

ez_app_windows :: proc(app_state: ^AppState) {
	ctx := &app_state.ui_state.mu_ctx
	ui := &app_state.ui_state

	user_input := new(UserInput, context.allocator)

	vault : ^crypto_core.Vault
	get_latest_vault(vault, ss.from_string("test", 255))

	starting := true
	entering_password_starting := true
	
	for !WindowShouldClose() {
		free_all(context.temp_allocator)
		process_user_input(user_input, ui)

		mu.begin(ctx)

		clear(&ui.tab_ids)

		{//------------------------------------- Side Panel -----------------------------------------------
			r := mu.Rect{0,0,uiw(ui, 0.2), ui.screen_height}
			mu.begin_panel_window(ctx, "Side panel", r, opt = {.NO_CLOSE, .NO_INTERACT, .NO_TITLE, .NO_SCROLL}) 
			defer mu.end_panel_window(ctx)

			if app_state.command == .start {
				
			} else {
				mu.layout_row(
					ctx,
					{uiw(ui, 0.15)},
					measure_text_height(ctx.style.font)*2
				)
				if app_state.command == .view_vault {
					if .SUBMIT in mu.button(ctx, "Add Entry",.NONE, {}) {
						app_state.command = .add_entry
						ui.scroll_state = 0
					}
				} else {
					if .SUBMIT in mu.button(ctx, "View Vault",.NONE, {}) {
						reset_state(app_state)
						app_state.command = .view_vault
						ui.scroll_state = 0
					}
				}
				if !crypto_core.vault_is_locked(vault) {
					if .SUBMIT in mu.button(ctx, "Lock Vault", .NONE, {}) {
						reset_state(app_state)
						crypto_core.lock_vault(vault, app_state.password)
					}
				}
				mu.label(ctx, "Filter by")
				mu.textbox(ctx, ui.text_bufs[.filter].buf[:], &ui.text_bufs[.filter].len)
				append(&ui.tab_ids, ctx.last_id)
				mu.layout_row(ctx, {uiw(ui, 0.19)}, 50)
				starts_with := ui.filter_checkbox == FilterState.starts_with
				contains := ui.filter_checkbox == FilterState.contains
				ends_with := ui.filter_checkbox == FilterState.ends_with

				if .CHANGE in mu.checkbox(ctx, "Starts with", &starts_with, local_style = .RadioButton) {
					ui.filter_checkbox = .starts_with
				}
				if .CHANGE in mu.checkbox(ctx, "Contains", &contains, local_style = .RadioButton) {
					ui.filter_checkbox = .contains
				}
				if .CHANGE in mu.checkbox(ctx, "Ends with", &ends_with, local_style = .RadioButton) {
					ui.filter_checkbox = .ends_with
				}
				mu.checkbox(ctx, "Case sensitive", &ui.case_sensitive_search)
			}
		} // -------------------------End of side panel -----------------------------------------------------

		// --------------------------- MAIN PANEL ---------------------------------------------------------------
		main_banner_text : string
		switch app_state.command {
			case .start: main_banner_text = "START"
			case .main_menu: main_banner_text = "MAIN MENU"
			case .view_vault: main_banner_text = "VIEW VAULT"
			case .add_entry: main_banner_text = "ADD ENTRY"
			case .delete_entry: main_banner_text = "DELETE ENTRY"
			case .edit_entry: main_banner_text = "EDIT ENTRY"
			case .entering_password: main_banner_text = "EDIT PASSWORD"
		}
		{mu.begin_panel_window(ctx, main_banner_text, mu.Rect{uiw(ui, 0.2), 0 , uiw(ui, 0.8), ui.screen_height}, {.NO_CLOSE, .ALIGN_CENTER, .EXPANDED})
			defer mu.end_panel_window(ctx)
			switch app_state.command {
				case .start: {
					mu.layout_row(
						ctx,
						{
							uiw(ui, 0.4),
						},
						measure_text_height(ctx.style.font),
					)
					mu.label(ctx, "Enter User id")
					res := mu.textbox(ctx, ui.text_bufs[.username].buf[:], &ui.text_bufs[.username].len, {.ALIGN_CENTER})
					append(&ui.tab_ids, ctx.last_id)
					if starting {
						mu.set_focus(ctx, ctx.last_id)
						starting = false
					}
					if .SUBMIT in res{
						mu.set_focus(ctx, ctx.last_id)
						zero_text_buffer(&ui.text_bufs[.username])
						app_state.command = .view_vault
						ui.scroll_state = 0
					}
				}
				case .view_vault: {
					if crypto_core.vault_is_locked(vault) {
						mu.layout_row(
							ctx, 
							{uiw(ui, 0.8)},
							measure_text_height(ctx.style.font)*2,
						)
						// TODO: Add wrong password prompt
						mu.label(ctx, "VAULT IS LOCKED. ENTER PASSWORD")
						password_box_result := mu.textbox(ctx, ui.text_bufs[.password].buf[:], &ui.text_bufs[.password].len, opt = {.ALIGN_CENTER}, local_style = .PasswordText)
						append(&ui.tab_ids, ctx.last_id)
						if entering_password_starting {
							mu.set_focus(ctx, ctx.last_id)
							entering_password_starting = false
						}
						if .SUBMIT in password_box_result {
							password := EzString{data = ui.text_bufs[.password].buf, len = u8(ui.text_bufs[.password].len)}
							crypto_core.open_vault(vault, password)
							
							fmt.println(password, "X")
							mu.set_focus(ctx, ctx.last_id)
							app_state.password = password
							reset_state(app_state)
						}
					} else {
						for i in 0 ..< crypto_core.vault_number_of_entries(vault) {
							temp_entry := crypto_core.get_entry(vault, i)
							entry_id: string = strings.clone_from_bytes(temp_entry.id.data[:temp_entry.id.len], allocator = context.temp_allocator)
							filter := strings.clone_from_bytes(ui.text_bufs[.filter].buf[:ui.text_bufs[.filter].len], allocator = context.temp_allocator)
							if !ui.case_sensitive_search {
								filter = strings.to_lower(filter, allocator = context.temp_allocator)
								entry_id = strings.to_lower(entry_id, allocator = context.temp_allocator)
							}
							switch ui.filter_checkbox {
								case .contains: {
									if !strings.contains(entry_id, filter) {
										continue
									}
								}
								case .starts_with: {
									if !strings.starts_with(entry_id, filter) {
										continue
									}
								}
								case .ends_with: {
									if !strings.ends_with(entry_id, filter) {
										continue
									}
								}
							}
							mu.layout_row(
								ctx,
								{
									measure_text_width(ctx.style.font, "LOOOOOOOOOOOOOOOOOOOOOOOONG"),
									measure_text_width(ctx.style.font, "Copy password"),
								},
								measure_text_height(ctx.style.font)*2
								)
							temp_entry = crypto_core.get_entry(vault, i)
							if .SUBMIT in mu.button(ctx, ss.as_string(&(temp_entry.id))) {
								ui.selected_entry = int(i)
								ui.starting_edit = true
								app_state.command = .edit_entry;
							}
							{mu.layout_column(ctx)
								mu.layout_row(ctx, {200}, measure_text_height(ctx.style.font)+10)
								mu.push_id_string(ctx, ss.as_string(&temp_entry.username))
								if .SUBMIT in mu.button(ctx, "Copy username") {}
								mu.pop_id(ctx)
								mu.push_id_string(ctx, ss.as_string(&temp_entry.id))
								if .SUBMIT in mu.button(ctx, "Copy password") {
									set_clipboard(ss.to_cstring(temp_entry.password, context.temp_allocator))
								}
								mu.pop_id(ctx)
							}
							mu.label(ctx, "")
						}
					}
				}
				case .add_entry: {
					mu.layout_row(ctx, {300, 100, 100}, 100)
					{mu.layout_column(ctx)
						mu.layout_row(ctx, {300}, 40)
						mu.label(ctx, "Entry ID")
						mu.label(ctx, "Username")
						mu.label(ctx, "Password")
						mu.label(ctx, "Note")
					}
					{mu.layout_column(ctx)
						mu.layout_row(ctx, {300}, 40)

						if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.entry_id].buf[:], &ui.text_bufs[.entry_id].len) {
							get_and_add_entry(app_state, vault)
						}
						append(&ui.tab_ids, ctx.last_id)
						if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.username].buf[:], &ui.text_bufs[.username].len) {
							get_and_add_entry(app_state, vault)
						}
						append(&ui.tab_ids, ctx.last_id)
						if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.password].buf[:], &ui.text_bufs[.password].len) {
							get_and_add_entry(app_state, vault)
						}
						append(&ui.tab_ids, ctx.last_id)
						if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.note].buf[:], &ui.text_bufs[.note].len) {
							get_and_add_entry(app_state, vault)
						}
						append(&ui.tab_ids, ctx.last_id)

					}
					{mu.layout_column(ctx)
						mu.layout_row(ctx, {200}, 200)

						if .SUBMIT in mu.button(ctx, "ADD") {
							append(&ui.tab_ids, ctx.last_id)
							new_entry := crypto_core.Entry {
								id = EzString{len = u8(ui.text_bufs[.entry_id].len), data = ui.text_bufs[.entry_id].buf},
								username = EzString{len = u8(ui.text_bufs[.username].len), data = ui.text_bufs[.username].buf},
								password = EzString{len = u8(ui.text_bufs[.password].len), data = ui.text_bufs[.password].buf},
								note = EzString{len = u8(ui.text_bufs[.note].len), data = ui.text_bufs[.note].buf},
							}
							crypto_core.add_entry(vault, new_entry)
							app_state.command = .view_vault
							
						}
					}
						mu.layout_row(ctx, {uiw(ui, 0.5)})
						mu.label(ctx, "Password should include:")
						mu.layout_row(ctx, {uiw(ui, 0.50)}, 50)
						mu.checkbox(ctx, "Numbers (0-9)", &ui.password_gen_boxes.numbers)
						mu.checkbox(ctx, "Specials (!@#$%^&*()-_=+)", &ui.password_gen_boxes.special)
						mu.checkbox(ctx, "Capital letters", &ui.password_gen_boxes.uppers)
						mu.slider(ctx, &ui.password_gen_boxes.len, 1, 255, 1)

						mu.layout_row(ctx, {uiw(ui, 0.50)}, 50)
						if .SUBMIT in mu.button(ctx, "GENERATE PASSWORD") {
							generate_password(ui)
						}

				}
				case .delete_entry: {
	
				}
				case .edit_entry: {

					if ui.starting_edit {
						selected_entry := crypto_core.get_entry(vault, ui.selected_entry)
						ui.text_bufs[.entry_id].buf = selected_entry.id.data
						ui.text_bufs[.entry_id].len = int(selected_entry.id.len)
	
						ui.text_bufs[.username].buf = selected_entry.username.data
						ui.text_bufs[.username].len = int(selected_entry.username.len)
	
						ui.text_bufs[.password].buf = selected_entry.password.data
						ui.text_bufs[.password].len = int(selected_entry.password.len)
	
						ui.text_bufs[.note].buf = selected_entry.note.data
						ui.text_bufs[.note].len = int(selected_entry.note.len)
						ui.starting_edit = false
					}

					if ui.confirming_edit {
						mu.layout_row(ctx, {300}, 50)
						mu.label(ctx, "Confirm edit?")
						mu.layout_row(ctx, {300, 300}, 50)
						if .SUBMIT in mu.button(ctx, "YES") {
							confirm_edit(app_state, vault)
						}
						if .SUBMIT in mu.button(ctx, "NO") {
							reset_state(app_state)
							app_state.command = .view_vault
						}
					} else if ui.confirming_delete {
						mu.layout_row(ctx, {300}, 50)
						mu.label(ctx, "DELETE ENTRY?")
						mu.layout_row(ctx, {300, 300}, 50)
						if .SUBMIT in mu.button(ctx, "YES") {
							fmt.println(ui.selected_entry)
							crypto_core.delete_entry(vault, ui.selected_entry)
							reset_state(app_state)
							app_state.command = .view_vault
							ui.confirming_delete = false
						}
						if .SUBMIT in mu.button(ctx, "NO") {
							ui.confirming_delete = false
							reset_state(app_state)
							app_state.command = .view_vault
						}
					} else {
						mu.layout_row(ctx, {500}, 50)
						label_string : EzString
						ss.extend_with_string(&label_string, "EDITING ENTRY: ")
						temp_entry := crypto_core.get_entry(vault, ui.selected_entry)
						ss.extend_in_place(&label_string, &temp_entry.id)
						mu.label(ctx, ss.as_string(&label_string))
	
						mu.layout_row(ctx, {300, 100, 100}, 100)
						{mu.layout_column(ctx)
							mu.layout_row(ctx, {300}, 40)
							mu.label(ctx, "Entry ID")
							mu.label(ctx, "Username")
							mu.label(ctx, "Password")
							mu.label(ctx, "Note")
						}
	
						{mu.layout_column(ctx)
							mu.layout_row(ctx, {300}, 40)
							if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.entry_id].buf[:], &ui.text_bufs[.entry_id].len) {
								append(&ui.tab_ids, ctx.last_id)
								ui.confirming_edit = true
							}
							if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.username].buf[:], &ui.text_bufs[.username].len) {
								append(&ui.tab_ids, ctx.last_id)
								ui.confirming_edit = true
							}
							if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.password].buf[:], &ui.text_bufs[.password].len) {
								append(&ui.tab_ids, ctx.last_id)
								ui.confirming_edit = true
							}
							if .SUBMIT in mu.textbox(ctx, ui.text_bufs[.note].buf[:], &ui.text_bufs[.note].len) {
								append(&ui.tab_ids, ctx.last_id)
								ui.confirming_edit = true
							}
							if .SUBMIT in mu.button(ctx, "Confirm edit") {
								append(&ui.tab_ids, ctx.last_id)
								ui.confirming_edit = true
							}
							mu.label(ctx, "DANGER ZONE")
							if .SUBMIT in mu.button(ctx, "DELETE ENTRY") {
								ui.confirming_delete = true
							}
						}
					}
				}
				case .entering_password: {
	
				}
				case .main_menu: {

				}
	
			}
		} // ------------------------- END OF MAIN PANEL -------------------------------------------

		mu.end(ctx)

		render(ui)
	}
}

main :: proc() {

	app_state := new(AppState, context.allocator)

	// ui := new(UiState)

	initialize_ui(&app_state.ui_state)

	app_state.ui_state.bg = {90, 95, 100, 255}
    initialize_renderer(&app_state.ui_state)
    defer destroy_renderer(&app_state.ui_state)
	defer clear_clipboard("Clipboard was cleared by EzPassMan. You're welcome ;)")
    ez_app_windows(app_state)
}

